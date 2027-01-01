//! The MCP gateway's host side.
//!
//! One connection per session and integration, made at its first need: a
//! search that needs its catalog, or a call. On connecting, the catalog is
//! listed and recorded; it is listed again when the server says its tools
//! changed.
//!
//! A local server is started in a bubblewrap sandbox of its own, its
//! install directory read-only and a private home, and a view of the
//! session's workspace only where its configuration asks for one and the
//! root agent's grants give it: grants derived for the server's
//! `IntegrationSession`, which shape its sandbox and authorize nothing. It
//! is an attached process of the root agent's, at most
//! [`MAX_LOCAL_SERVERS_PER_SESSION`] to a session, and stops when the
//! session closes or the host stops; its standard error is kept as an
//! artifact with its end.
//!
//! It has no network and no secret unless its configuration declares them: then
//! a model's call that starts it carries its launch's authorization
//! ([`Launching::Call`]), per-process grants minted for its process, and it
//! runs through its own egress gateway exactly as a process granted network
//! does, what it writes scrubbed of what it holds. A search's listing and a
//! person's prompt start it holding nothing ([`Launching::Listing`]), and a
//! call stops such a server and starts it again under its launch. A server
//! whose own grants are revoked, or whose declaration has changed since it
//! started, is started again at the next call; one whose integration is
//! disabled is stopped at once, its grants revoked
//! ([`McpGateway::stop_integration`]).
//!
//! A remote server's credential is resolved at each request, and
//! only while the `IntegrationSession` holds `secrets.use` for it, which the
//! gateway mints for the session from the binding the integration's
//! configuration names. No model ever holds or sees it. A binding of `type =
//! "OAUTH"` is read from the session its person signed in, its access token
//! renewed as it is used and sent to the integration's URL alone; a `401` is
//! told to the session, which renews once, and a second, a renewal that cannot
//! be made, or a `403` asking more scope is a need for its person to sign in,
//! the scopes the server asked kept for the next sign-in. Before a call is
//! sent, [`McpGateway::sign_in_need`] says whether its integration needs a
//! sign-in now, so the turn holds the call unsent. An editor's remote server's
//! headers are held here for its session, never recorded, and sent as given at
//! each request under the same `secrets.use`.
//!
//! A call's result is external evidence: its text items joined, its structured
//! content kept as JSON, and its images, audio and embedded binary resources
//! stored as artifacts and named. A tool that reports an error has failed,
//! definitely; one that does not answer in time is `UNKNOWN`, and the server is
//! told the call was given up on.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oath_core::capability::{
    BUILT_IN_CREDENTIAL_RULE, Capability, CapabilityGrant, DelegationPolicy, GrantConstraints,
    GrantIssuer, GrantLifetime, GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::event::{CapabilityGrantIssued, DomainEvent, NewEvent, StreamRef};
use oath_core::extension::{
    Extension, ExtensionSource, IntegrationConfig, IntegrationTransport, WorkspaceRequest,
};
use oath_core::ids::{ArtifactId, ExtensionId, GrantId, PrincipalId, SessionId};
use oath_core::process::CommandLine;
use oath_core::secret::{CredentialResolver, Secret};
use oath_core::sensitivity::Sensitivity;
use oath_core::time::Clock;
use oath_execution::background::ChannelControl;
use oath_execution::sandbox::ExtensionMount;
use oath_execution::supervisor::Launch;
use oath_execution::{
    CapabilityContext, CapabilityError, PolicyBroker, ProcessSupervisor, WorkspaceAccess,
};
use oath_extensions::http::HttpClient;
use oath_extensions::mcp::http::HttpTransport;
use oath_extensions::mcp::stdio::StdioTransport;
use oath_extensions::mcp::{CallResult, ContentItem, McpClient, McpError, Transport};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// A connection to one server.
pub type Connection = McpClient<Arc<dyn Transport>>;

/// The most local servers a session runs at once. **Provisional**: a session
/// uses a few servers, and each is a process tree in a sandbox of its own; a
/// fifth is refused until one stops.
pub const MAX_LOCAL_SERVERS_PER_SESSION: usize = 4;

/// What a call produced, for the operation that made it.
#[derive(Debug)]
pub struct CallOutcome {
    /// What the agent is shown: bounded by the caller.
    pub observation: String,
    /// The structured content, if any.
    pub structured: Option<serde_json::Value>,
    /// The artifacts its media were stored in.
    pub artifacts: Vec<ArtifactId>,
    /// Its content items as the observation shows them, in order: what an
    /// SDK call returns to code.
    pub content: Vec<ContentValue>,
    /// The URIs of the resource links it gave, which reach the task from
    /// this server.
    pub links: Vec<String>,
}

/// A call or a resource's read that failed
/// ([`McpGateway::call`], [`McpGateway::read_resource`]), and whether the
/// server answered it: a tool's result marked `isError`, or a JSON-RPC
/// error, whose words reach the caller as the failure's and so carry in
/// what a result from that server carries, a private integration's
/// tainting the task that reads them.
#[derive(Debug)]
pub struct Failed {
    /// Why, as the operation records it and its caller reads it.
    pub error: CapabilityError,
    /// Whether the server answered with its own words, which `error`
    /// quotes; `false` for a failure the host met, and for an answer lost,
    /// whose words never reached the caller.
    pub answered: bool,
    /// The artifacts an `isError` result's media were stored in, which the
    /// failure names to its caller and its outcome keeps.
    pub artifacts: Vec<ArtifactId>,
}

impl From<CapabilityError> for Box<Failed> {
    fn from(error: CapabilityError) -> Self {
        Box::new(Failed {
            error,
            answered: false,
            artifacts: Vec::new(),
        })
    }
}

impl Failed {
    /// The failure `error` is: answered when the server's own words are in
    /// it, a JSON-RPC error's message.
    fn of(error: &McpError, mapped: CapabilityError) -> Box<Self> {
        Box::new(Self {
            error: mapped,
            answered: matches!(error, McpError::Remote { .. }),
            artifacts: Vec::new(),
        })
    }
}

/// What a resource's read produced: each item, stored as an artifact.
#[derive(Debug, Default)]
pub struct ReadOutcome {
    /// Its items, in the server's order.
    pub items: Vec<ReadItem>,
    /// The artifacts they were stored in, in order.
    pub artifacts: Vec<ArtifactId>,
}

/// One item of a resource's contents, as stored.
#[derive(Debug, Clone)]
pub struct ReadItem {
    /// Its URI, as the server gave it.
    pub uri: String,
    /// Its media type: the server's, cleaned, else `text/plain` for text and
    /// `application/octet-stream` for bytes.
    pub media_type: String,
    /// Where it is stored.
    pub artifact_id: ArtifactId,
    /// How many bytes it holds.
    pub bytes: usize,
    /// Its text, for a text item.
    pub text: Option<String>,
}

/// A server's media type as an artifact is labelled with: its visible
/// characters, at most 127, else the default for text or bytes.
fn media_type(given: Option<&str>, text: bool) -> String {
    let cleaned: String = given
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(127)
        .collect();
    if !cleaned.trim().is_empty() {
        cleaned
    } else if text {
        "text/plain".to_owned()
    } else {
        "application/octet-stream".to_owned()
    }
}

/// One content item of a call's result, for code.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContentValue {
    /// Text.
    Text {
        /// The text.
        text: String,
    },
    /// A resource, by its URI, with its text when the server embedded it.
    Resource {
        /// Its URI.
        uri: String,
        /// Its text, when embedded.
        text: Option<String>,
    },
    /// Media or a binary resource, stored as an artifact.
    Artifact {
        /// Where it is stored.
        artifact_id: ArtifactId,
        /// Its media type, as the server gave it.
        media_type: String,
        /// The resource's URI, for a resource.
        uri: Option<String>,
    },
}

/// Where local servers are started: the host's process supervisor, and
/// where each session's workspace is on the host.
#[derive(Debug, Clone)]
pub struct LocalLauncher {
    supervisor: Arc<ProcessSupervisor>,
    roots: crate::roots::RootDirectories,
    /// Where a declared reference's value or stand-in is read at a launch;
    /// `None` refuses every launch that holds one.
    secrets: Option<Arc<dyn oath_execution::process_secrets::ProcessSecrets>>,
}

impl LocalLauncher {
    /// Servers started through `supervisor`, each over its session's root
    /// in `roots`.
    #[must_use]
    pub const fn new(
        supervisor: Arc<ProcessSupervisor>,
        roots: crate::roots::RootDirectories,
    ) -> Self {
        Self {
            supervisor,
            roots,
            secrets: None,
        }
    }

    /// The same, a launch's declared references read through `secrets`: the
    /// bindings for processes a person declared.
    #[must_use]
    pub fn with_secrets(
        mut self,
        secrets: Arc<dyn oath_execution::process_secrets::ProcessSecrets>,
    ) -> Self {
        self.secrets = Some(secrets);
        self
    }
}

/// What a connection that must start a local server may start it holding.
#[derive(Debug, Clone, Copy)]
pub enum Launching<'a> {
    /// A model's call, or a resource's read: a server whose configuration
    /// declares network or secrets is reached only as started under its
    /// declaration's grants, which `authorization` holds when the call's
    /// preparation found it was to be started
    /// ([`McpGateway::needs_launch`]); one running without them is stopped
    /// and started again.
    Call(&'a oath_execution::capability::Authorization),
    /// A search's listing, a person's prompt, or a sign-in's check: what
    /// runs is reused, and a server not running is started holding nothing
    /// of its own, as every local server was before (a choice: no
    /// question is asked where nothing the agent asked for is sent).
    Listing,
}

/// A local server the gateway started for a session.
#[derive(Debug)]
struct Local {
    /// Its process, which the session's deletion ends first rather than
    /// being refused for.
    process_id: oath_core::ids::ProcessId,
    control: Arc<ChannelControl>,
    /// The workspace view it was started with, fixed for its life: a sandbox
    /// is not changed in place.
    access: WorkspaceAccess,
    /// What its person let it do, for a server of their editor's.
    let_do: Option<oath_core::extension::EditorServerReach>,
    /// The `IntegrationSession` grants that view was derived from.
    grants: Vec<GrantId>,
    /// What its configuration declared, as it was started under it: its
    /// network and references, each granted to its process; empty for a
    /// server started holding nothing.
    declared: oath_core::extension::LaunchDeclaration,
    /// Whether it was started under its declaration's grants.
    granted: bool,
    /// Its process's own grants, which end with it, or are revoked when
    /// its integration is disabled.
    own: Vec<GrantId>,
    /// Its place among the session's local servers, given up with it.
    _seat: Seat,
    /// A project's server's program as it was digested before its launch,
    /// each file's copy bound over its place, kept while it runs; empty for any
    /// other server.
    _program: oath_execution::isolation::program::KeptProgram,
}

/// What a local server is started with, each path canonical
/// ([`McpGateway::local_paths`]).
struct LocalPaths {
    /// Its program.
    program: String,
    /// Its `directory`, mounted at its own path.
    directory: Option<PathBuf>,
    /// A project's server's program as it was digested, and each copy's
    /// place inside the sandbox: within its `directory`, at the file's own
    /// path; and through the workspace, for a file an argument names there,
    /// at `/workspace/<path>`, bound only where the workspace is shown.
    kept: oath_execution::isolation::program::KeptProgram,
    within_directory: Vec<(String, PathBuf)>,
    through_workspace: Vec<(String, PathBuf)>,
}

/// A local server's process that has started and not yet answered, and what stops it.
type Starting = (oath_core::ids::ProcessId, Arc<ChannelControl>);

/// A session's connection to one integration.
#[derive(Debug)]
struct Entry {
    client: Arc<Connection>,
    local: Option<Local>,
    /// When it was last asked for, by which the longest unused makes room.
    used: std::time::Instant,
    /// How many times its integration had been stopped when its connection
    /// began ([`McpGateway::stop_integration`]): one made before a stop
    /// is never used after it.
    generation: u64,
}

/// A session's place for one integration: empty, or holding its connection.
///
/// Locked for as long as connecting takes, which is that session's and that
/// integration's business only; the map of slots is locked just long enough
/// to find one, as a kernel's is.
type Slot = Arc<tokio::sync::Mutex<Option<Entry>>>;

/// How many local servers each session runs or is starting.
type Seats = Arc<std::sync::Mutex<HashMap<SessionId, usize>>>;

/// One of a session's [`MAX_LOCAL_SERVERS_PER_SESSION`] places, taken before
/// a server starts and given up when it is dropped.
#[derive(Debug)]
struct Seat {
    seats: Seats,
    session: SessionId,
}

impl Seat {
    fn take(seats: &Seats, session: SessionId) -> Option<Self> {
        let mut held = seats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = held.entry(session).or_default();
        if *count >= MAX_LOCAL_SERVERS_PER_SESSION {
            return None;
        }
        *count += 1;
        Some(Self {
            seats: Arc::clone(seats),
            session,
        })
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut held = self
            .seats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.session) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.session);
            }
        }
    }
}

/// A local server a person's editor passed, as this process holds it for its session.
pub(crate) struct EditorLocal {
    /// What it is, as its person is asked about it: none other is started by what is held here.
    pub(crate) digest: oath_core::artifact::ContentDigest,
    /// The files of the session's folder it runs, as they were then.
    pub(crate) files: Vec<oath_core::extension::ProgramFile>,
    /// The folder that is its home, its own and kept between its runs.
    pub(crate) home: Option<PathBuf>,
    /// Its variables, each with what it holds, kept here and nowhere else.
    pub(crate) variables: Vec<(String, Secret)>,
    /// Its arguments that hold a credential, kept the same way: its command is without them.
    pub(crate) arguments: Vec<oath_execution::given::GivenArgument>,
    /// Where it is run from.
    pub(crate) run: crate::editor_servers::RunFrom,
    /// The folder its session works in.
    pub(crate) folder: PathBuf,
}

/// How a server a person's editor passed last came to start, as its person is told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// It ran.
    Ran,
    /// It did not, and why, in words for its person.
    Failed(String),
}

/// How long a server of their editor's has to start before it ever ran here. **Provisional**: it may be
/// fetching what it runs, which takes as long as its person's line does.
const FIRST_START: Duration = Duration::from_secs(90);

/// How long one that did not start is left before a listing starts it again: each would hold a turn for as
/// long as it takes. **Provisional**.
const TRIED_AGAIN: Duration = Duration::from_secs(300);

/// How much of the end of what one said as it failed its person is shown.
const LAST_WORDS: usize = 600;

/// The gateway.
pub struct McpGateway {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    artifacts: Arc<dyn ArtifactStore>,
    resolver: Arc<dyn CredentialResolver>,
    http: Option<Arc<dyn HttpClient>>,
    broker: PolicyBroker,
    launcher: std::sync::RwLock<Option<LocalLauncher>>,
    slots: std::sync::Mutex<HashMap<(SessionId, ExtensionId), Slot>>,
    /// How many times each integration's servers were stopped because it
    /// was disabled ([`Self::stop_integration`]): what fences a connection
    /// begun before a disable, so its server is never kept or its call sent.
    stops: std::sync::Mutex<HashMap<ExtensionId, u64>>,
    seats: Seats,
    /// An editor's servers' headers, by session and server, held in this
    /// process alone and never stored.
    held: HeldHeaders,
    /// An editor's local servers, held the same way.
    locals: std::sync::Mutex<HashMap<(SessionId, ExtensionId), Arc<EditorLocal>>>,
    /// Each server's process that is starting, for a stop to end: its slot is held until it has.
    starting: std::sync::Mutex<HashMap<(SessionId, ExtensionId), Starting>>,
    /// How each of those last started, and when.
    starts: std::sync::Mutex<HashMap<(SessionId, ExtensionId), (Start, std::time::Instant)>>,
    /// The person's MCP sessions, for an integration whose binding is
    /// `OAUTH`: the host's, found when first needed, unless the runtime was
    /// given its own.
    sessions: crate::mcp_sign_in::SessionsSlot,
}

/// An editor's servers' headers, shared with each request's supplier.
type HeldHeaders = Arc<std::sync::Mutex<HashMap<(SessionId, ExtensionId), Vec<(String, Secret)>>>>;

impl std::fmt::Debug for McpGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpGateway").finish_non_exhaustive()
    }
}

/// The gateway's own view of a failure: a capability error the operation
/// records.
fn failed(error: &McpError) -> CapabilityError {
    match error {
        McpError::Timeout => CapabilityError::Timeout {
            after_ms: u64::try_from(oath_extensions::mcp::client::CALL_TIMEOUT.as_millis())
                .unwrap_or(u64::MAX),
            outcome: None,
        },
        // Sent, and the answer lost: what the server did is not known.
        McpError::Interrupted(_) => CapabilityError::Interrupted {
            detail: format!("{error}; whether the server did it is not known"),
        },
        // Refused before the server acted, or never sent: definite, and a
        // model's call is held for its person's sign-in.
        McpError::SignInNeeded(need) => CapabilityError::SignInNeeded {
            integration: need.integration.clone(),
            scopes: need.scopes.clone(),
            detail: need.to_string(),
        },
        other => CapabilityError::ProcessFailed {
            detail: other.to_string(),
        },
    }
}

fn unsupported(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::UnsupportedOperation {
        detail: detail.into(),
    }
}

/// The filesystem capabilities a workspace view is derived from: read, and
/// for a writable view the four a writable directory cannot tell apart.
const READ: &str = "filesystem.read";
const MUTATING: [&str; 4] = [
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

fn capability(name: &str) -> Capability {
    name.parse().expect("a built-in capability name is valid")
}

/// The capabilities `access` is derived from.
fn needed(access: WorkspaceAccess) -> Vec<Capability> {
    match access {
        WorkspaceAccess::Hidden => Vec::new(),
        WorkspaceAccess::ReadOnly => vec![capability(READ)],
        WorkspaceAccess::ReadWrite => std::iter::once(READ)
            .chain(MUTATING)
            .map(capability)
            .collect(),
    }
}

/// The narrower of what the root agent's authority gives and what the
/// configuration asks for.
const fn narrowed(held: WorkspaceAccess, asked: WorkspaceRequest) -> WorkspaceAccess {
    match (held, asked) {
        (_, WorkspaceRequest::None) | (WorkspaceAccess::Hidden, _) => WorkspaceAccess::Hidden,
        (_, WorkspaceRequest::Read) | (WorkspaceAccess::ReadOnly, _) => WorkspaceAccess::ReadOnly,
        (WorkspaceAccess::ReadWrite, WorkspaceRequest::Write) => WorkspaceAccess::ReadWrite,
    }
}

/// How one capability of a server's view is held.
#[derive(Debug, Clone)]
enum Source {
    /// By a grant the `IntegrationSession` already holds.
    Held(GrantId),
    /// By the root agent's grant, from which one is to be derived.
    Derive(Box<CapabilityGrant>),
}

/// The view a server is to be started with, and the grants it rests on.
#[derive(Debug)]
struct Plan {
    access: WorkspaceAccess,
    sources: Vec<(Capability, Source)>,
}

/// Paths below which a server's directory may not be mounted: the
/// sandbox's own. Mounting there would cover the workspace, the private home,
/// or what the sandbox itself provides.
const RESERVED_TARGETS: &[&str] = &[
    oath_execution::sandbox::WORKSPACE_TARGET,
    oath_execution::sandbox::HOME_TARGET,
    "/proc",
    "/dev",
    "/tmp",
];

impl McpGateway {
    /// A gateway reaching remote servers through `http`, when given one, and
    /// resolving credentials with `resolver`, its broker given `required`,
    /// as every broker the runtime builds is. It starts no local server until
    /// it is given a [`LocalLauncher`].
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        artifacts: Arc<dyn ArtifactStore>,
        resolver: Arc<dyn CredentialResolver>,
        http: Option<Arc<dyn HttpClient>>,
        required: &crate::required_checks::VerifySettings,
    ) -> Self {
        let broker = crate::required_checks::policy_broker(&db, &writer, &clock, required);
        Self {
            db,
            writer,
            clock,
            artifacts,
            resolver,
            http,
            broker,
            launcher: std::sync::RwLock::new(None),
            slots: std::sync::Mutex::default(),
            stops: std::sync::Mutex::default(),
            seats: Arc::default(),
            held: Arc::default(),
            locals: std::sync::Mutex::default(),
            starting: std::sync::Mutex::default(),
            starts: std::sync::Mutex::default(),
            sessions: crate::mcp_sign_in::slot(None),
        }
    }

    /// The same gateway, reading an `OAUTH` binding's session from
    /// `sessions`.
    #[must_use]
    pub fn with_sessions(mut self, sessions: crate::mcp_sign_in::SessionsSlot) -> Self {
        self.sessions = sessions;
        self
    }

    /// Hold `headers` for `session_id`'s editor server `extension_id`,
    /// replacing what was held, to be sent with its every request from now
    /// on. Nothing holding none is held.
    pub fn hold_headers(
        &self,
        session_id: SessionId,
        extension_id: ExtensionId,
        headers: Vec<(String, Secret)>,
    ) {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if headers.is_empty() {
            held.remove(&(session_id, extension_id));
        } else {
            held.insert((session_id, extension_id), headers);
        }
    }

    /// Hold `local` as `session_id`'s editor server `extension_id`, in place of what was held, for as
    /// long as its editor offers it. One that is another than was held is started anew.
    pub(crate) fn hold_local(
        &self,
        session_id: SessionId,
        extension_id: ExtensionId,
        local: Option<EditorLocal>,
    ) {
        let mut held = self
            .locals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = match local {
            Some(local) => held.insert((session_id, extension_id), Arc::new(local)),
            None => held.remove(&(session_id, extension_id)),
        };
        let now = held
            .get(&(session_id, extension_id))
            .map(|now| now.digest.clone());
        drop(held);
        // How another started says nothing of this one.
        if before.is_some_and(|before| Some(&before.digest) != now.as_ref()) {
            self.forget_start(session_id, extension_id);
        }
    }

    /// Forget how `extension_id` last started in `session_id`, so that it is tried again when it is next
    /// asked for.
    pub(crate) fn forget_start(&self, session_id: SessionId, extension_id: ExtensionId) {
        self.starts().remove(&(session_id, extension_id));
    }

    fn starting(&self) -> std::sync::MutexGuard<'_, HashMap<(SessionId, ExtensionId), Starting>> {
        (self.starting.lock()).unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn starts(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<(SessionId, ExtensionId), (Start, std::time::Instant)>>
    {
        (self.starts.lock()).unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How the editor's server `extension_id` of `session_id` last started, if it was to since it was last
    /// offered.
    pub(crate) fn last_start(
        &self,
        session_id: SessionId,
        extension_id: ExtensionId,
    ) -> Option<Start> {
        let starts = self.starts();
        starts
            .get(&(session_id, extension_id))
            .map(|(start, _)| start.clone())
    }

    /// What `session_id` holds of the editor's local server `extension`, and what its person lets it do.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] for one this process holds nothing of, whose editor has to offer it
    /// again, and one no person enabled as it is.
    fn editor_local(
        &self,
        session_id: SessionId,
        extension: &Extension,
    ) -> Result<(Arc<EditorLocal>, oath_core::extension::EditorServerReach), CapabilityError> {
        let held = self
            .locals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(session_id, extension.id))
            .cloned();
        let local = held.ok_or_else(|| {
            unsupported(
                "the person's editor gave this server for the session, and this host was started \
                 again since: it runs once the session is opened in the editor again",
            )
        })?;
        if local.digest != extension.identity.digest {
            return Err(unsupported(
                "the person's editor passes another server in this one's place now",
            ));
        }
        let folder = local.folder.to_string_lossy();
        let enabled = oath_store::repository::editor_server::enabled(
            &self.db.reader()?,
            &folder,
            &extension.identity.digest,
        )?
        .ok_or_else(|| unsupported("no person enabled this server as it is now"))?;
        Ok((local, enabled.reach))
    }

    /// Where the programs of an editor's servers are looked for, what nothing is shown of, and what is a
    /// secret to a session that works in `workspace_id`; none where this host starts no local server.
    pub(crate) fn places(
        &self,
        workspace_id: oath_core::ids::WorkspaceId,
    ) -> Option<(
        Arc<oath_execution::sandbox::toolchain::Toolchain>,
        oath_execution::reserved::ReservedDirectories,
        Arc<oath_execution::secret_paths::SecretRules>,
    )> {
        let launcher = self
            .launcher
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let launcher = launcher.as_ref()?;
        let (toolchain, reserved) = launcher.supervisor.places();
        let rules = launcher.roots.classified(workspace_id).secrets().rules();
        Some((toolchain, reserved, rules))
    }

    /// Start local servers through `launcher` from now on: the host's
    /// supervisor, which a host built with another sandbox backend replaces
    /// before any session runs.
    pub fn launch_with(&self, launcher: LocalLauncher) {
        *self
            .launcher
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(launcher);
    }

    fn slot(&self, session_id: SessionId, extension_id: ExtensionId) -> Slot {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(slots.entry((session_id, extension_id)).or_default())
    }

    /// The session's connection to `extension`'s server, made and its
    /// catalog listed if it has none.
    ///
    /// A local server is started in a sandbox of its own, registered as an
    /// attached process owned by the calling root agent and its task, with
    /// no operation. It is started again when its process has ended, or when
    /// the grants its sandbox was derived from no longer give the view it has,
    /// since a sandbox is not changed in place.
    ///
    /// # Errors
    ///
    /// A connection to an integration that no longer takes part is
    /// refused, and one its integration was disabled while it was being
    /// made is not kept: its server is stopped, its own grants revoked
    /// first, and nothing of the call that needed it is sent.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] when the server cannot be started,
    /// reached or initialized, the session already runs
    /// [`MAX_LOCAL_SERVERS_PER_SESSION`] local servers, the catalog cannot
    /// be recorded, or the integration does not take part, or stopped
    /// taking part meanwhile.
    pub async fn connection(
        &self,
        context: &CapabilityContext,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
        launching: Launching<'_>,
    ) -> Result<Arc<Connection>, CapabilityError> {
        // What an editor's server sees of the folder is what its person said as they enabled it.
        let mut as_enabled = None;
        let mut let_do = None;
        if extension.source == ExtensionSource::Editor
            && config.transport == IntegrationTransport::Stdio
        {
            let (_, reach) = self.editor_local(context.session_id, extension)?;
            as_enabled = Some(IntegrationConfig {
                workspace: reach.workspace(),
                ..config.clone()
            });
            let_do = Some(reach);
            if matches!(launching, Launching::Listing)
                && let Some((Start::Failed(why), at)) =
                    self.starts().get(&(context.session_id, extension.id))
                && at.elapsed() < TRIED_AGAIN
            {
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("the server `{name}` did not start a moment ago: {why}"),
                });
            }
        }
        let config = as_enabled.as_ref().unwrap_or(config);
        // A local server that mounts the session's workspace sees the
        // person's folder, never a child's view, so no child reaches it,
        // whatever was handed.
        if config.transport == IntegrationTransport::Stdio
            && config.workspace != WorkspaceRequest::None
            && self.delegators_root(context)?.is_some()
        {
            return Err(unsupported(format!(
                "the local server `{name}` mounts the session's workspace, so a child agent never \
                 reaches it"
            )));
        }
        // Read before whether it takes part, which a disable changes before
        // it stops anything: a disable this misses moves the count, which is
        // read again below, so nothing it disabled is kept or reached.
        let since = self.generation(extension.id);
        self.takes_part(extension, name)?;
        let slot = self.slot(context.session_id, extension.id);
        let mut held = slot.lock().await;
        if self.generation(extension.id) != since {
            if let Some(stale) = held.take() {
                self.stop_stale(context.session_id, stale).await;
            }
            return Err(disabled_meanwhile(name));
        }
        if let Some(entry) = held.as_mut() {
            entry.used = std::time::Instant::now();
            let current = match &entry.local {
                None => true,
                Some(local) => {
                    local.control.ending().is_none()
                        && local.let_do == let_do
                        && self.still_fits(context, extension, config, local)?
                        && self.declared_fits(config, local, launching)
                }
            } && entry.generation == since;
            if current {
                return Ok(Arc::clone(&entry.client));
            }
            let stale = held.take().expect("present just above");
            if stale.generation == since {
                stop(stale).await;
            } else {
                // Made before a disable it outlived, the integration
                // enabled again since: its grants end now, as the
                // disable's would have ended them.
                self.stop_stale(context.session_id, stale).await;
            }
        }
        let entry = match config.transport {
            IntegrationTransport::Http => {
                let transport = self
                    .remote(
                        context.session_id,
                        context.principal_id,
                        extension,
                        name,
                        config,
                    )
                    .map_err(|e| unsupported(e.to_string()))?;
                let client = match McpClient::connect(transport).await {
                    Ok(client) => client,
                    Err(error) => {
                        self.keep_asked(extension, name, config, &error).await;
                        return Err(failed(&error));
                    }
                };
                self.list(extension, &client).await?;
                Entry {
                    client: Arc::new(client),
                    local: None,
                    used: std::time::Instant::now(),
                    generation: since,
                }
            }
            // Boxed: a launch's future is large, and every call's future
            // that may start one would otherwise carry it inline.
            IntegrationTransport::Stdio => {
                let began = std::time::Instant::now();
                let started =
                    Box::pin(self.start_local(context, extension, name, config, launching, since))
                        .await;
                if extension.source == ExtensionSource::Editor {
                    let key = (context.session_id, extension.id);
                    let mut starts = self.starts();
                    match &started {
                        Ok(_) => {
                            starts.insert(key, (Start::Ran, std::time::Instant::now()));
                        }
                        // With the last it said, where it said anything.
                        Err(_) if starts.get(&key).is_some_and(|(_, at)| *at >= began) => {}
                        // Nothing of it was started: its place is another's for now, or its person
                        // stopped it.
                        Err(CapabilityError::InvalidArguments { .. }) => {}
                        Err(_) if self.generation(extension.id) != since => {
                            starts.remove(&key);
                        }
                        Err(error) => {
                            let why = Start::Failed(error.to_string());
                            starts.insert(key, (why, std::time::Instant::now()));
                        }
                    }
                }
                // A stop ends one that is starting, which then did not fail by itself.
                match started {
                    Err(_) if self.generation(extension.id) != since => {
                        return Err(disabled_meanwhile(name));
                    }
                    started => started?,
                }
            }
        };
        // Disabled while it was being made, which can take seconds: never
        // kept, and nothing of the call that needed it sent. A disable after
        // this finds it kept, and stops it once this lock is let go.
        if self.generation(extension.id) != since {
            self.stop_stale(context.session_id, entry).await;
            return Err(disabled_meanwhile(name));
        }
        let client = Arc::clone(&entry.client);
        *held = Some(entry);
        Ok(client)
    }

    /// How many times `extension_id`'s servers were stopped because it was
    /// disabled.
    fn generation(&self, extension_id: ExtensionId) -> u64 {
        self.stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&extension_id)
            .copied()
            .unwrap_or(0)
    }

    /// Refuse a connection to `extension`, the integration `name`, unless
    /// its record takes part now; a record that cannot be read refuses it,
    /// failing closed.
    fn takes_part(&self, extension: &Extension, name: &str) -> Result<(), CapabilityError> {
        let current = oath_store::repository::extension::get(&self.db.reader()?, extension.id)?;
        if current.is_some_and(|current| current.takes_part()) {
            return Ok(());
        }
        Err(CapabilityError::NotFound {
            detail: format!("integration {name} does not take part now, so nothing was sent"),
        })
    }

    /// Stop `entry`, made before its integration was disabled: its local
    /// server's own grants revoked first, then the server stopped.
    async fn stop_stale(&self, session_id: SessionId, entry: Entry) {
        if let Some(local) = &entry.local {
            revoke_own(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                session_id,
                local.process_id,
                "its integration was disabled while its server was starting or in use",
            );
        }
        stop(entry).await;
    }

    /// Start `extension`'s local server for the session and connect to it.
    async fn start_local(
        &self,
        context: &CapabilityContext,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
        launching: Launching<'_>,
        generation: u64,
    ) -> Result<Entry, CapabilityError> {
        let launcher = self
            .launcher
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| unsupported("this host starts no local MCP server"))?;
        // What it holds of its own: under a call, what its declaration was
        // granted for this launch, read now; a declaration the call holds no
        // launch of is refused before anything starts, so the call is sent to
        // nothing. A listing starts it holding nothing.
        let (elevated, granted) = match launching {
            Launching::Call(authorization) if !config.declared.is_empty() => {
                if self.delegators_root(context)?.is_some() {
                    return Err(unsupported(child_launch_refused(name)));
                }
                let elevated = oath_execution::capability::process::launch_elevation(
                    authorization,
                    extension.id,
                    launcher.secrets.as_deref(),
                )?
                .ok_or_else(|| CapabilityError::ProcessFailed {
                    detail: format!(
                        "the local server `{name}` declares network or secrets, and this call \
                         holds no launch of it: it stopped or changed since the call was \
                         authorized, so nothing was sent; call again, and its launch is asked \
                         for anew"
                    ),
                })?;
                (elevated, true)
            }
            _ => (oath_execution::supervisor::Elevated::none(), false),
        };
        // An editor's own server is given what its person gave it, from its first start.
        let editor = (extension.source == ExtensionSource::Editor)
            .then(|| self.editor_local(context.session_id, extension))
            .transpose()?;
        let seat = match Seat::take(&self.seats, context.session_id) {
            Some(seat) => seat,
            None => {
                self.forget_ended(context.session_id);
                if let Some(seat) = Seat::take(&self.seats, context.session_id) {
                    seat
                } else {
                    self.make_room(context.session_id).await;
                    Seat::take(&self.seats, context.session_id).ok_or_else(|| {
                    CapabilityError::InvalidArguments {
                        detail: format!(
                            "the session already runs {MAX_LOCAL_SERVERS_PER_SESSION} local MCP \
                             servers, all of them in use; another starts once one is not"
                        ),
                    }
                })?
                }
            }
        };
        let LocalPaths {
            program,
            directory,
            kept,
            within_directory,
            through_workspace,
        } = match &editor {
            Some((local, _)) => {
                let (toolchain, _) = launcher.supervisor.places();
                let (program, _) = local.run.inside(&local.folder, &toolchain);
                let kept = self.as_it_was(local, extension)?;
                // Shown where the folder is, whether or not the rest of it is.
                let through_workspace = (kept.files())
                    .map(|(path, copy)| {
                        let at = format!("{}/{path}", oath_execution::sandbox::WORKSPACE_TARGET);
                        (at, copy.to_path_buf())
                    })
                    .collect();
                LocalPaths {
                    program,
                    directory: None,
                    kept,
                    within_directory: Vec::new(),
                    through_workspace,
                }
            }
            None => self.local_paths(extension, config)?,
        };
        let plan = self.plan(context, extension, config)?;
        let grants = self.mint(context, extension.id, &plan)?;
        // The server's process belongs to the session's root agent and task,
        // and to no operation: it outlives the call that needed it. Started
        // by a child's call, it is still the root's, for the task that
        // delegated the child: a child's calls reach the session's connection,
        // which outlives the child.
        let owner = match self.delegators_root(context)? {
            Some((agent_id, task_id)) => CapabilityContext {
                agent_id,
                task_id,
                operation: None,
                ..*context
            },
            None => CapabilityContext {
                operation: None,
                ..*context
            },
        };
        let directory_text = directory.as_ref().map(|d| d.to_string_lossy().into_owned());
        // Mounted at its own path, so the server's argv needs no rewriting;
        // under `/usr` it is already shown.
        let mut extensions: Vec<ExtensionMount> = directory_text
            .iter()
            .zip(directory.iter())
            .filter(|(text, _)| !text.starts_with("/usr/"))
            .map(|(text, dir)| ExtensionMount::package(text.clone(), dir.clone()))
            .collect();
        // Each file of a project's server's program as it was digested,
        // read-only over its place, after its directory so each lies over
        // what it covers: the server runs what was checked, never what a
        // process with the folder writable put there. Through the workspace
        // only where the sandbox shows it, laid beneath its masks, so a secret
        // path stays masked whatever names it.
        extensions.extend(
            within_directory
                .into_iter()
                .map(|(target, copy)| ExtensionMount::package(target, copy)),
        );
        if plan.access != WorkspaceAccess::Hidden || editor.is_some() {
            extensions.extend(
                through_workspace
                    .into_iter()
                    .map(|(target, copy)| ExtensionMount::package(target, copy)),
            );
        }
        let workspace_root = launcher.roots.path(context.workspace_id).ok_or_else(|| {
            CapabilityError::ProcessFailed {
                detail: "the session's workspace is not open on this host".to_owned(),
            }
        })?;
        let mut args: Vec<String> = config.command.iter().skip(1).cloned().collect();
        let mut elevated = elevated;
        let mut cwd = directory_text.unwrap_or_else(|| oath_execution::sandbox::HOME_TARGET.into());
        let mut given_by = None;
        if let Some((local, reach)) = &editor {
            let (toolchain, _) = launcher.supervisor.places();
            args = local.run.inside(&local.folder, &toolchain).1;
            // In the folder, as its editor starts one there, but for what would run a package the folder has
            // in the place of the one its person was told of.
            if plan.access != WorkspaceAccess::Hidden && !local.run.takes_the_folders(&local.folder)
            {
                cwd = oath_execution::sandbox::WORKSPACE_TARGET.into();
            }
            let mut folders = local.run.folders.clone();
            if reach.sees_what_it_names() {
                folders.extend(local.run.names.iter().cloned());
                // What looks like a secret in the folder is kept from everything that works there; its
                // person named these to this one.
                let readable = |path: &String| {
                    ResourceScope::workspace_path(context.workspace_id, path).is_some_and(|scope| {
                        let reads = oath_execution::secret_paths::secret_path_read();
                        !self.broker.denies(context, reads, scope)
                    })
                };
                elevated.secret_paths = (local
                    .run
                    .secret_of_project
                    .iter()
                    .filter(|path| readable(path))
                    .cloned())
                .collect();
            }
            let mut variables: Vec<(String, Secret)> = (local.variables.iter())
                .map(|(name, value)| {
                    let value = value.expose_to_send();
                    let inside = crate::editor_servers::RunFrom::value_inside(value, &local.folder);
                    let value = inside.unwrap_or_else(|| value.to_owned());
                    (name.clone(), Secret::new(value))
                })
                .collect();
            // Started in the folder, Python looks there first for whatever a module of its name loads.
            let safe = "PYTHONSAFEPATH";
            if local.run.runs_a_module_from_elsewhere(&local.folder)
                && !variables.iter().any(|(name, _)| name == safe)
            {
                variables.push((safe.to_owned(), Secret::new("1".to_owned())));
            }
            let given = oath_execution::given::Given {
                variables,
                arguments: local.arguments.clone(),
                network: reach.network(),
                folders,
                path: local.run.path(&toolchain).into_iter().collect(),
                home: local.home.clone(),
            };
            given_by = Some(given.looked_for());
            elevated.given = Some(given);
        }
        let channelled = launcher
            .supervisor
            .start_extension(Launch {
                elevated,
                context: &owner,
                access: plan.access,
                workspace_root: &workspace_root,
                cwd,
                command: CommandLine { program, args },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: None,
                extensions,
                // A local server's launch is no operation's effect: each
                // call is marked when its request is written.
                dispatch: None,
                // Its root's classified paths bound read-only, no grant of
                // the agent's asked: a server writes none.
                protection: oath_execution::protected::Protection::classified(
                    launcher.roots.classified(context.workspace_id),
                ),
            })
            .await?;
        let control = Arc::clone(&channelled.control);
        let process_id = channelled.process_id;
        // Its process's own grants, minted for its identity at the call's
        // authorization: what a revocation ends it for. Read without failing
        // the launch, which has started: a list that cannot be read leaves none
        // to watch, and its grants still end with its process.
        let own = if granted {
            self.db
                .reader()
                .ok()
                .and_then(|reader| {
                    grant_repo::list_active_for_subject(&reader, GrantSubject::Process(process_id))
                        .ok()
                })
                .unwrap_or_default()
                .into_iter()
                .map(|grant| grant.id)
                .collect()
        } else {
            Vec::new()
        };
        // What it says reaches the host scrubbed of the values and stand-ins
        // it holds, line by line, as its standard error is kept.
        // An editor's server holds what may be in any word, so each message is
        // read before it is scrubbed.
        let said = match given_by {
            Some(looked_for) => oath_execution::scrub::messages(channelled.stdout, looked_for),
            None => oath_execution::scrub::lines(channelled.stdout, channelled.scrubber),
        };
        let transport: Arc<dyn Transport> = Arc::new(StdioTransport::new(said, channelled.stdin));
        // One that fetches what it runs, and keeps it, takes long the once.
        let has_run = self.last_start(context.session_id, extension.id) == Some(Start::Ran);
        let within = if editor.is_some() && !has_run {
            FIRST_START
        } else {
            oath_extensions::mcp::client::INITIALIZE_TIMEOUT
        };
        // A stop that comes before it has started ends its process, by which this ends too.
        let key = (context.session_id, extension.id);
        self.starting()
            .insert(key, (process_id, Arc::clone(&control)));
        if self.generation(extension.id) != generation {
            control.stop();
        }
        let connected = async {
            let client = McpClient::connect_within(transport, within)
                .await
                .map_err(|e| failed(&e))?;
            self.list(extension, &client).await?;
            Ok::<_, CapabilityError>(client)
        }
        .await;
        self.starting().remove(&key);
        match connected {
            Ok(client) => Ok(Entry {
                client: Arc::new(client),
                local: Some(Local {
                    process_id,
                    control,
                    access: plan.access,
                    let_do: editor.as_ref().map(|(_, reach)| *reach),
                    grants,
                    declared: if granted {
                        config.declared.clone()
                    } else {
                        oath_core::extension::LaunchDeclaration::default()
                    },
                    granted,
                    own,
                    _seat: seat,
                    _program: kept,
                }),
                used: std::time::Instant::now(),
                generation,
            }),
            Err(error) => {
                // Its standard error is stored with its end, as an
                // artifact; what it said is not the model's to read here, and
                // its person is told the end of it.
                control.stop();
                control.ended().await;
                if editor.is_some() {
                    let said = control.stderr_tail(LAST_WORDS);
                    let why = match said.trim() {
                        "" => error.to_string(),
                        said => format!("{error}; the last it said was: {said}"),
                    };
                    self.starts()
                        .insert(key, (Start::Failed(why), std::time::Instant::now()));
                }
                Err(error)
            }
        }
    }

    /// The files of its session's folder that `local` runs, each kept as it is now, which must be as it was
    /// when its person let it run: one that changed since is another server, which no person was asked about.
    fn as_it_was(
        &self,
        local: &EditorLocal,
        extension: &Extension,
    ) -> Result<oath_execution::isolation::program::KeptProgram, CapabilityError> {
        let named = local.run.of_project_named();
        if named.is_empty() {
            return Ok(oath_execution::isolation::program::KeptProgram::default());
        }
        let read = oath_execution::isolation::program::program_files_kept(
            &local.folder,
            &named,
            None,
            &[],
            None,
        );
        let why = match read {
            Ok((files, kept)) if files == local.files => return Ok(kept),
            Ok((files, _)) => {
                let changed = (files.iter().filter(|now| !local.files.contains(now)))
                    .map(|file| file.path.as_str())
                    .chain(
                        (local.files.iter())
                            .filter(|then| !files.iter().any(|now| now.path == then.path))
                            .map(|then| then.path.as_str()),
                    )
                    .collect::<std::collections::BTreeSet<_>>();
                let changed: Vec<&str> = changed.into_iter().collect();
                format!("{} changed since", changed.join(", "))
            }
            Err(refused) => format!("what it runs of the folder cannot be read: {refused}"),
        };
        oath_extensions::sync::disable_changed(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            extension.id,
        )?;
        Err(unsupported(format!(
            "the server is not started: {why} the person let it run, so they are asked again, in \
             the editor, by `/servers`"
        )))
    }

    /// The root agent and the task that delegated `context`'s task, when that is
    /// a child's or an agent program's; `None` for a root's own. An agent or a
    /// task the store does not hold is a child's, failing closed.
    fn delegators_root(
        &self,
        context: &CapabilityContext,
    ) -> Result<Option<(oath_core::ids::AgentId, oath_core::ids::TaskId)>, CapabilityError> {
        let reader = self.db.reader()?;
        let agent = oath_store::repository::agent::get_agent(&reader, context.agent_id)?;
        let Some(agent) = agent else {
            return Ok(Some((context.agent_id, context.task_id)));
        };
        let programs = matches!(
            oath_execution::holder::subject_of(&self.db, context)?,
            GrantSubject::ProgramTask(_)
        );
        if agent.lineage.parent_agent_id.is_none() && !programs {
            return Ok(None);
        }
        let task = oath_store::repository::task::get(&reader, context.task_id)?
            .and_then(|task| task.parent_task_id)
            .unwrap_or(context.task_id);
        Ok(Some((agent.lineage.root_agent_id, task)))
    }

    /// The program and directory a local server is started with, each
    /// canonical, checked again now for a project's integration, since a
    /// path can change after it was found.
    fn local_paths(
        &self,
        extension: &Extension,
        config: &IntegrationConfig,
    ) -> Result<LocalPaths, CapabilityError> {
        let mut verified = None;
        if extension.source == ExtensionSource::Project {
            let root = extension
                .workspace_id
                .map(|id| oath_store::repository::workspace::get(&self.db.reader()?, id))
                .transpose()?
                .flatten()
                .and_then(|w| w.host_path)
                .ok_or_else(|| unsupported("the integration's project is not known"))?;
            oath_extensions::discovery::check_project_paths(config, std::path::Path::new(&root))
                .map_err(|refusal| unsupported(format!("the server is not started: {refusal}")))?;
            // The program it runs, digested again before every launch: a
            // change since a person enabled it, theirs or a sandboxed
            // process's, disables it and names what changed.
            let kept = oath_store::repository::extension::get_integration(
                &self.db.reader()?,
                extension.id,
            )?
            .map(|integration| integration.program)
            .unwrap_or_default();
            let checked = oath_extensions::discovery::check_project_program(
                config,
                std::path::Path::new(&root),
                &extension.location,
                &kept,
                extension.enabled_digest.as_ref(),
            );
            let why = match checked {
                Ok(Ok(kept)) => {
                    verified = Some((std::path::PathBuf::from(&root), kept));
                    None
                }
                Ok(Err(changed)) => Some(changed.to_string()),
                Err(refusal) => Some(format!(
                    "its program can no longer be pinned ({refusal}), so it is disabled"
                )),
            };
            if let Some(why) = why {
                tracing::warn!(
                    integration = %extension.identity.name,
                    %why,
                    "a project's local server was not started"
                );
                oath_extensions::sync::disable_changed(
                    &self.db,
                    &self.writer,
                    self.clock.as_ref(),
                    extension.id,
                )?;
                return Err(unsupported(format!("the server is not started: {why}")));
            }
        }
        let resolve = |path: &str| {
            std::fs::canonicalize(path)
                .map_err(|_| unsupported("a path the integration names does not resolve"))
        };
        let program = resolve(config.command.first().map_or("", String::as_str))?;
        let directory = config.directory.as_deref().map(resolve).transpose()?;
        // Mounted after the sandbox's own paths, it would lie over any of
        // them it is or contains, and within one of them it would cover what
        // the sandbox provides there. Within the private `/tmp` it covers
        // nothing but itself.
        if let Some(dir) = &directory
            && RESERVED_TARGETS.iter().any(|reserved| {
                std::path::Path::new(reserved).starts_with(dir)
                    || (*reserved != "/tmp" && dir.starts_with(reserved))
            })
        {
            return Err(unsupported(
                "the integration's `directory` covers a path its sandbox provides",
            ));
        }
        let shown = directory.as_ref().is_some_and(|d| program.starts_with(d))
            || program.starts_with("/usr/");
        if !shown {
            return Err(unsupported(
                "the integration's `command` lies neither within its `directory` nor under \
                 /usr, so its sandbox would not show it",
            ));
        }
        let mut paths = LocalPaths {
            program: program.to_string_lossy().into_owned(),
            directory,
            kept: oath_execution::isolation::program::KeptProgram::default(),
            within_directory: Vec::new(),
            through_workspace: Vec::new(),
        };
        if let Some((root, kept)) = verified {
            let root = std::fs::canonicalize(&root)
                .map_err(|_| unsupported("the integration's project is not known"))?;
            let through = oath_extensions::discovery::workspace_arguments(config);
            for (path, copy) in kept.files() {
                let at = root.join(path);
                if paths.directory.as_ref().is_some_and(|d| at.starts_with(d)) {
                    paths
                        .within_directory
                        .push((at.to_string_lossy().into_owned(), copy.to_path_buf()));
                }
                if through.iter().any(|named| named == path) {
                    paths.through_workspace.push((
                        format!("{}/{path}", oath_execution::sandbox::WORKSPACE_TARGET),
                        copy.to_path_buf(),
                    ));
                }
            }
            paths.kept = kept;
        }
        Ok(paths)
    }

    /// The view a local server is to have, and what holds each capability
    /// it rests on: the root agent's standing authority over the session's
    /// workspace, narrowed by what the configuration asks.
    ///
    /// A capability held only through a policy verdict, with no stored grant
    /// to derive from, is not passed on: the server gets the next narrower
    /// view, which fails closed.
    fn plan(
        &self,
        context: &CapabilityContext,
        extension: &Extension,
        config: &IntegrationConfig,
    ) -> Result<Plan, CapabilityError> {
        let root = CapabilityContext {
            operation: None,
            ..*context
        };
        if extension.source == ExtensionSource::Editor {
            return Ok(self.plan_as_let(&root, config));
        }
        let integration_id = extension.id;
        let held = WorkspaceAccess::derive(&self.broker, &root);
        let candidates = match narrowed(held, config.workspace) {
            WorkspaceAccess::ReadWrite => {
                vec![WorkspaceAccess::ReadWrite, WorkspaceAccess::ReadOnly]
            }
            WorkspaceAccess::ReadOnly => vec![WorkspaceAccess::ReadOnly],
            WorkspaceAccess::Hidden => Vec::new(),
        };
        let reader = self.db.reader()?;
        let now = self.clock.now();
        let workspace = ResourceScope::Workspace {
            workspace_id: context.workspace_id,
        };
        let covers = |grant: &CapabilityGrant, wanted: &Capability| {
            grant.capability == *wanted
                && grant.resource_scope.contains(&workspace)
                && crate::grants::stored_grant_is_live(&self.db, grant.id, now)
        };
        let session_grants = grant_repo::list_active_for_subject(
            &reader,
            GrantSubject::IntegrationSession {
                integration_id,
                session_id: context.session_id,
            },
        )?;
        let root_grants = grant_repo::list_active_for_subject(
            &reader,
            oath_execution::holder::subject_of(&self.db, context)?,
        )?;
        for access in candidates {
            let sources: Option<Vec<(Capability, Source)>> = needed(access)
                .into_iter()
                .map(|wanted| {
                    if let Some(grant) = session_grants.iter().find(|g| covers(g, &wanted)) {
                        return Some((wanted, Source::Held(grant.id)));
                    }
                    root_grants
                        .iter()
                        .find(|g| {
                            covers(g, &wanted)
                                && oath_execution::delegation::may_delegate_lifetime(
                                    g.lifetime,
                                    GrantLifetime::Session,
                                )
                        })
                        .map(|g| (wanted, Source::Derive(Box::new(g.clone()))))
                })
                .collect();
            if let Some(sources) = sources {
                return Ok(Plan { access, sources });
            }
        }
        Ok(Plan {
            access: WorkspaceAccess::Hidden,
            sources: Vec::new(),
        })
    }

    /// The view an editor's server has: what its person said as they enabled it, whatever the agent may
    /// do itself, since they said it of the server. A rule that denies any of it to the session holds.
    fn plan_as_let(&self, root: &CapabilityContext, config: &IntegrationConfig) -> Plan {
        let workspace = ResourceScope::Workspace {
            workspace_id: root.workspace_id,
        };
        let asked = match config.workspace {
            WorkspaceRequest::Write => WorkspaceAccess::ReadWrite,
            WorkspaceRequest::Read => WorkspaceAccess::ReadOnly,
            WorkspaceRequest::None => WorkspaceAccess::Hidden,
        };
        let access = [asked, WorkspaceAccess::ReadOnly]
            .into_iter()
            .filter(|_| asked != WorkspaceAccess::Hidden)
            .find(|access| {
                !(needed(*access).into_iter())
                    .any(|wanted| self.broker.denies(root, wanted, workspace.clone()))
            })
            .unwrap_or(WorkspaceAccess::Hidden);
        Plan {
            access,
            sources: Vec::new(),
        }
    }

    /// Mint the grants `plan` derives for the `IntegrationSession`, each
    /// from the root agent's, and return every grant the view rests on. A
    /// derived grant ends with its parent: revoking the root's revokes it, and
    /// the server is then started again under what is left.
    fn mint(
        &self,
        context: &CapabilityContext,
        integration_id: ExtensionId,
        plan: &Plan,
    ) -> Result<Vec<GrantId>, CapabilityError> {
        let subject = GrantSubject::IntegrationSession {
            integration_id,
            session_id: context.session_id,
        };
        let mut grants = Vec::with_capacity(plan.sources.len());
        let mut batch = Vec::new();
        for (wanted, source) in &plan.sources {
            match source {
                Source::Held(id) => grants.push(*id),
                Source::Derive(parent) => {
                    let grant = CapabilityGrant {
                        id: self.writer.ids().next(),
                        principal_id: parent.principal_id,
                        subject,
                        capability: wanted.clone(),
                        resource_scope: ResourceScope::Workspace {
                            workspace_id: context.workspace_id,
                        },
                        constraints: parent.constraints,
                        issued_by: GrantIssuer::Delegation {
                            parent_grant_id: parent.id,
                        },
                        reason: "the view of the workspace a local MCP server's sandbox shows"
                            .into(),
                        parent_grant_id: Some(parent.id),
                        lifetime: GrantLifetime::Session,
                        delegation_policy: DelegationPolicy::default(),
                        created_at: self.clock.now(),
                        expires_at: parent.expires_at,
                        consumed_at: None,
                        held_for_operation_id: None,
                        status: GrantStatus::Active,
                    };
                    grants.push(grant.id);
                    batch.push((
                        NewEvent::builder(
                            StreamRef::capability(grant.id),
                            grant.created_at,
                            DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
                        )
                        .principal(grant.principal_id)
                        .session(context.session_id)
                        .build(),
                        vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
                    ));
                }
            }
        }
        if !batch.is_empty() {
            self.writer.commit_all(batch)?;
        }
        Ok(grants)
    }

    /// Whether a running server's sandbox is still what the session's
    /// grants give: each grant it rests on live, and the view they would
    /// give now the one it has.
    fn still_fits(
        &self,
        context: &CapabilityContext,
        extension: &Extension,
        config: &IntegrationConfig,
        local: &Local,
    ) -> Result<bool, CapabilityError> {
        let now = self.clock.now();
        if !local
            .grants
            .iter()
            .all(|id| crate::grants::stored_grant_is_live(&self.db, *id, now))
            || !self.own_in_force(local)
        {
            return Ok(false);
        }
        Ok(self.plan(context, extension, config)?.access == local.access)
    }

    /// Whether every grant `local`'s process holds of its own is still in
    /// force: none revoked or invalidated. Its chain is not asked: an answer
    /// "once" is spent by the call that started it, and what it minted for the
    /// process runs to the process's end.
    fn own_in_force(&self, local: &Local) -> bool {
        let Ok(reader) = self.db.reader() else {
            return false;
        };
        let now = self.clock.now();
        local.own.iter().all(|id| {
            grant_repo::get(&reader, *id)
                .ok()
                .flatten()
                .is_some_and(|grant| {
                    grant.status == GrantStatus::Active
                        && grant.expires_at.is_none_or(|at| at > now)
                })
        })
    }

    /// Whether a running server holds what its configuration declares now,
    /// as `launching` needs it: one started under its declaration's grants
    /// serves anything while its declaration is unchanged; one started holding
    /// nothing serves a listing, and a call only when its configuration
    /// declares nothing.
    fn declared_fits(
        &self,
        config: &IntegrationConfig,
        local: &Local,
        launching: Launching<'_>,
    ) -> bool {
        if local.granted {
            return local.declared == config.declared;
        }
        matches!(launching, Launching::Listing) || config.declared.is_empty()
    }

    /// Whether a call to `extension`'s local server in `session_id` would
    /// start it under its declaration: its configuration declares network or
    /// secrets, and no server of the session's started under that declaration
    /// still runs with its grants live. What a call's preparation asks to join
    /// the launch's authorization to its own. A server being started meanwhile
    /// counts as not running, so the launch is asked for; grants minted for a
    /// process never started end with the call's operation.
    #[must_use]
    pub fn needs_launch(
        &self,
        session_id: SessionId,
        extension: &Extension,
        config: &IntegrationConfig,
    ) -> bool {
        if config.transport != IntegrationTransport::Stdio || config.declared.is_empty() {
            return false;
        }
        let slot = self.slot(session_id, extension.id);
        let Ok(held) = slot.try_lock() else {
            return true;
        };
        !held
            .as_ref()
            .and_then(|entry| entry.local.as_ref())
            .is_some_and(|local| {
                local.control.ending().is_none()
                    && local.granted
                    && local.declared == config.declared
                    && self.own_in_force(local)
            })
    }

    /// Whether `session_id` holds a connection to `extension_id` whose
    /// local server, if it has one, still runs; one being made counts.
    #[must_use]
    pub fn running(&self, session_id: SessionId, extension_id: ExtensionId) -> bool {
        let slot = self.slot(session_id, extension_id);
        let Ok(held) = slot.try_lock() else {
            return true;
        };
        held.as_ref().is_some_and(|entry| {
            entry
                .local
                .as_ref()
                .is_none_or(|local| local.control.ending().is_none())
        })
    }

    /// Stop every session's local server of `extension_id` now, each
    /// process's own grants revoked first, `why`: its integration was
    /// disabled, by its person or because its digest changed. Its end is
    /// recorded by its supervision, with its standard error. Returns how many
    /// were stopped at once.
    ///
    /// Called once the disable is recorded. A connection being made or used
    /// meanwhile holds its slot: the count of the integration's stops,
    /// moved first, makes that connection refuse its call and stop a
    /// server it started rather than keep it, and the slot is waited for,
    /// so a server kept just before the count moved is stopped as soon as
    /// it is let go.
    pub fn stop_integration(&self, extension_id: ExtensionId, why: &str) -> usize {
        let stopped_at = {
            let mut stops = self
                .stops
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let count = stops.entry(extension_id).or_default();
            *count += 1;
            *count
        };
        let slots: Vec<(SessionId, Slot)> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((_, extension), _)| *extension == extension_id)
            .map(|((session, _), slot)| (*session, Arc::clone(slot)))
            .collect();
        let mut stopped = 0;
        for (session_id, slot) in slots {
            let Ok(mut held) = slot.try_lock() else {
                let starting = self.starting().get(&(session_id, extension_id)).cloned();
                if let Some((process_id, control)) = starting {
                    let (db, writer) = (&self.db, &self.writer);
                    revoke_own(db, writer, self.clock.as_ref(), session_id, process_id, why);
                    control.stop();
                    stopped += 1;
                }
                self.stop_when_free(session_id, slot, stopped_at, why);
                continue;
            };
            let Some(entry) = held.take() else {
                continue;
            };
            if let Some(local) = entry.local {
                revoke_own(
                    &self.db,
                    &self.writer,
                    self.clock.as_ref(),
                    session_id,
                    local.process_id,
                    why,
                );
                local.control.stop();
                stopped += 1;
            }
        }
        stopped
    }

    /// Wait for `slot`, held by a connection being made or used, and then
    /// stop what it keeps that was made before the stop `stopped_at`
    /// counted, its own grants revoked first, `why`. A host with no async
    /// runtime to wait on leaves it to the connection, which refuses its
    /// call and stops what it started, and to its session's close.
    fn stop_when_free(&self, session_id: SessionId, slot: Slot, stopped_at: u64, why: &str) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("a disabled integration's busy server could not be waited for");
            return;
        };
        let db = Arc::clone(&self.db);
        let writer = Arc::clone(&self.writer);
        let clock = Arc::clone(&self.clock);
        let why = why.to_owned();
        runtime.spawn(async move {
            let mut held = slot.lock().await;
            if !held
                .as_ref()
                .is_some_and(|entry| entry.generation < stopped_at)
            {
                return;
            }
            let Some(entry) = held.take() else {
                return;
            };
            drop(held);
            if let Some(local) = &entry.local {
                revoke_own(
                    &db,
                    &writer,
                    clock.as_ref(),
                    session_id,
                    local.process_id,
                    &why,
                );
            }
            stop(entry).await;
        });
    }

    /// Give up the session's local servers whose processes have ended, so
    /// their places can be taken. A slot being connected is skipped.
    fn forget_ended(&self, session_id: SessionId) {
        let slots: Vec<Slot> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((session, _), _)| *session == session_id)
            .map(|(_, slot)| Arc::clone(slot))
            .collect();
        for slot in slots {
            if let Ok(mut held) = slot.try_lock()
                && held
                    .as_ref()
                    .and_then(|e| e.local.as_ref())
                    .is_some_and(|l| l.control.ending().is_some())
            {
                *held = None;
            }
        }
    }

    /// Stop the one of `session_id`'s local servers that was longest not asked for and is in the middle
    /// of nothing, so that another starts in its place; it starts again when it is next asked for.
    async fn make_room(&self, session_id: SessionId) {
        let slots: Vec<Slot> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((session, _), _)| *session == session_id)
            .map(|(_, slot)| Arc::clone(slot))
            .collect();
        type Used = (bool, std::time::Instant);
        let mut longest: Option<(Used, tokio::sync::OwnedMutexGuard<Option<Entry>>)> = None;
        for slot in slots {
            // One being made or asked for is in use; so is one whose connection a call holds.
            let Ok(held) = slot.try_lock_owned() else {
                continue;
            };
            let idle = (held.as_ref()).filter(|entry| Arc::strong_count(&entry.client) == 1);
            // One its person was asked about for this launch is stopped last: starting it asks again.
            let used = idle.and_then(|entry| Some((entry.local.as_ref()?.granted, entry.used)));
            let Some(used) = used else {
                continue;
            };
            if longest.as_ref().is_none_or(|(at, _)| used < *at) {
                longest = Some((used, held));
            }
        }
        if let Some((_, mut held)) = longest
            && let Some(entry) = held.take()
        {
            if let Some(local) = &entry.local {
                revoke_own(
                    &self.db,
                    &self.writer,
                    self.clock.as_ref(),
                    session_id,
                    local.process_id,
                    "it made room for another of the session's servers",
                );
            }
            stop(entry).await;
        }
    }

    /// List `client`'s catalog and record it: its tools, and its resources,
    /// resource templates and prompts.
    ///
    /// A listing of resources or of prompts that fails, or passes its bound,
    /// records none of that kind and leaves the tools standing: a URI is
    /// then read only through a link, and no prompt is offered, until the
    /// next listing (a choice: a server's broken resources must not
    /// cost the person its tools).
    async fn list(
        &self,
        extension: &Extension,
        client: &Connection,
    ) -> Result<(), CapabilityError> {
        let listed = client.list_tools().await.map_err(|e| failed(&e))?;
        let resources = client.list_resources().await.unwrap_or_else(|error| {
            tracing::warn!(%error, "an integration's resources could not be listed; none is recorded");
            Vec::new()
        });
        let prompts = client.list_prompts().await.unwrap_or_else(|error| {
            tracing::warn!(%error, "an integration's prompts could not be listed; none is recorded");
            Vec::new()
        });
        let recorded = oath_extensions::mcp::catalog::record_listing(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            extension,
            client.server(),
            oath_extensions::mcp::catalog::Listing {
                tools: &listed,
                resources: &resources,
                prompts: &prompts,
            },
        )?;
        if !recorded.left_out.is_empty() {
            tracing::warn!(
                left_out = recorded.left_out.len(),
                "an integration listed resources or prompts its catalog cannot hold"
            );
        }
        // A tool refused, a schema the walk could not bound among them, is
        // not recorded, and said so.
        for (tool, refusal) in &recorded.refused {
            tracing::warn!(
                integration = %extension.identity.name,
                tool = %oath_core::text::reveal(tool),
                %refusal,
                "an integration listed a tool its catalog refuses; it is not offered"
            );
        }
        // What its server changed or listed since a person accepted its
        // tools is offered to no model until a person accepts it.
        if !recorded.held_back.is_empty() {
            tracing::warn!(
                integration = %extension.identity.name,
                held_back = recorded.held_back.len(),
                "an integration's tools changed since a person accepted them; they are held \
                 back until `oath extension tools` accepts them"
            );
        }
        Ok(())
    }

    /// Read `uri` on `connection`, within the call timeout, and store each of
    /// its items as an artifact: text as its bytes, a blob decoded, each
    /// classed `sensitivity`, its integration's. Whether `uri` may be read is
    /// the caller's to have decided, before this sends anything. Relists the
    /// catalog if the server said it changed.
    ///
    /// # Errors
    ///
    /// As [`Self::call`], and [`CapabilityError::ProcessFailed`] for
    /// contents past [`oath_core::extension::MAX_RESOURCE_READ_BYTES`] or a
    /// blob that is not base64, nothing of it kept.
    pub async fn read_resource(
        &self,
        session_id: SessionId,
        connection: &Arc<Connection>,
        extension: &Extension,
        uri: &str,
        sensitivity: Sensitivity,
    ) -> Result<ReadOutcome, Box<Failed>> {
        let result = connection
            .read_resource(uri, oath_extensions::mcp::client::CALL_TIMEOUT)
            .await;
        self.after(session_id, connection, extension, &result).await;
        let items = result.map_err(|error| {
            let mapped = match &error {
                McpError::TooLarge("resource") => CapabilityError::ProcessFailed {
                    detail: format!(
                        "the resource is larger than {} MiB, the most one read takes; nothing \
                         of it was kept",
                        oath_core::extension::MAX_RESOURCE_READ_BYTES / (1024 * 1024)
                    ),
                },
                other => failed(other),
            };
            Failed::of(&error, mapped)
        })?;
        self.kept(items, sensitivity).map_err(Into::into)
    }

    /// Each item of a read decoded and checked whole, then stored, classed
    /// `sensitivity`, so a read that fails keeps nothing.
    fn kept(
        &self,
        items: Vec<oath_extensions::mcp::client::ResourceItem>,
        sensitivity: Sensitivity,
    ) -> Result<ReadOutcome, CapabilityError> {
        // Decoded and checked whole before anything is stored, so a read
        // that fails keeps nothing.
        let mut decoded = Vec::with_capacity(items.len());
        for item in items {
            let (bytes, text) = match (item.text, item.blob) {
                (Some(text), _) => (text.clone().into_bytes(), Some(text)),
                (None, Some(blob)) => (
                    decode_base64(&blob).ok_or_else(|| CapabilityError::ProcessFailed {
                        detail: "the server answered with an item that is not base64; nothing of \
                                 it was kept"
                            .into(),
                    })?,
                    None,
                ),
                (None, None) => (Vec::new(), Some(String::new())),
            };
            let media_type = media_type(item.mime_type.as_deref(), text.is_some());
            decoded.push((item.uri, media_type, bytes, text));
        }
        let mut outcome = ReadOutcome::default();
        for (uri, media_type, bytes, text) in decoded {
            let artifact_id = self
                .artifacts
                .put(
                    &bytes,
                    PutRequest::new(oath_core::artifact::ArtifactKind::Blob, media_type.clone())
                        .sensitivity(sensitivity),
                )?
                .id;
            outcome.artifacts.push(artifact_id);
            outcome.items.push(ReadItem {
                uri,
                media_type,
                artifact_id,
                bytes: bytes.len(),
                text,
            });
        }
        // Every item stored, the read's outcome naming them not yet
        // committed.
        if !outcome.artifacts.is_empty() {
            oath_core::failpoint!("mcp.result_stored");
        }
        Ok(outcome)
    }

    /// Get `prompt` of `extension` on `connection` with `arguments`, within the
    /// call timeout. Relists the catalog if the server said it changed.
    ///
    /// # Errors
    ///
    /// As [`Self::call`].
    pub async fn get_prompt(
        &self,
        session_id: SessionId,
        connection: &Arc<Connection>,
        extension: &Extension,
        prompt: &str,
        arguments: &std::collections::BTreeMap<String, String>,
    ) -> Result<oath_extensions::mcp::PromptAnswer, CapabilityError> {
        let result = connection
            .get_prompt(
                prompt,
                arguments,
                oath_extensions::mcp::client::CALL_TIMEOUT,
            )
            .await;
        self.after(session_id, connection, extension, &result).await;
        result.map_err(|error| match error {
            McpError::TooLarge("prompt") => CapabilityError::ProcessFailed {
                detail: format!(
                    "the prompt's answer is larger than {} MiB, the most one message brings; \
                     nothing of it was kept",
                    oath_core::extension::MAX_RESOURCE_READ_BYTES / (1024 * 1024)
                ),
            },
            other => failed(&other),
        })
    }

    /// What follows any request on a connection: one given up on, cut off,
    /// or answered past a bound, which may leave the rest of the answer
    /// unread in its stream, is not used again; the scopes a sign-in was
    /// asked for are kept; and a catalog the server said changed is listed
    /// again.
    async fn after<T>(
        &self,
        session_id: SessionId,
        connection: &Arc<Connection>,
        extension: &Extension,
        result: &Result<T, McpError>,
    ) {
        if matches!(
            result,
            Err(McpError::Timeout | McpError::Interrupted(_) | McpError::TooLarge(_))
        ) {
            self.forget(session_id, extension.id, connection).await;
        }
        if let Err(error) = result {
            self.keep_asked_for(extension, error).await;
        }
        if connection.take_list_changed()
            && let Err(error) = self.list(extension, connection).await
        {
            tracing::warn!(%error, "an integration's changed catalog could not be listed");
            self.forget(session_id, extension.id, connection).await;
        }
    }

    /// The transport to a remote server, with its credential, if its
    /// configuration names one, resolved per request under the session's
    /// `secrets.use`.
    fn remote(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
    ) -> RuntimeResult<Arc<dyn Transport>> {
        let http = self.http.clone().ok_or_else(|| {
            RuntimeError::Configuration("this host reaches no remote server".into())
        })?;
        let url = config
            .url
            .clone()
            .ok_or_else(|| RuntimeError::Configuration("a remote integration has a url".into()))?;
        if extension.source == ExtensionSource::Editor {
            return self.editor_remote(session_id, principal_id, extension, url, http);
        }
        let credential = match &config.credential {
            None => None,
            Some(binding) => {
                let subject = GrantSubject::IntegrationSession {
                    integration_id: extension.id,
                    session_id,
                };
                let stored = oath_store::repository::credential::find(&self.db.reader()?, binding)?
                    .filter(|b| b.status == oath_core::inference::CredentialStatus::Active);
                let oauth = stored
                    .as_ref()
                    .filter(|b| b.credential_type == oath_core::inference::CredentialType::OAuth);
                if let Some(oauth) = oauth {
                    // An OAuth session's token goes in `Authorization` as a
                    // bearer token, as the specification requires.
                    if config
                        .header
                        .as_deref()
                        .is_some_and(|h| !h.eq_ignore_ascii_case("authorization"))
                    {
                        return Err(RuntimeError::Configuration(format!(
                            "integration {name}'s OAUTH binding is sent in `Authorization` alone"
                        )));
                    }
                    let target = crate::mcp_sign_in::McpTarget::of(extension.id, name, &url, oauth)
                        .map_err(RuntimeError::Configuration)?;
                    let sessions =
                        crate::mcp_sign_in::sessions_of(&self.sessions).map_err(|why| {
                            RuntimeError::Configuration(format!(
                                "integration {name}'s session cannot be read: {why}"
                            ))
                        })?;
                    self.grant_secrets_use(
                        subject,
                        principal_id,
                        extension.id,
                        "the integration's configuration names this credential binding",
                    )?;
                    let supply: oath_extensions::mcp::auth::CredentialSupplier =
                        Arc::new(OAuthSupply {
                            session: crate::mcp_sign_in::McpSession::new(sessions, target),
                            db: Arc::clone(&self.db),
                            subject,
                            integration_id: extension.id,
                            granted: std::sync::Mutex::default(),
                        });
                    Some((None, supply))
                } else {
                    self.grant_secrets_use(
                        subject,
                        principal_id,
                        extension.id,
                        "the integration's configuration names this credential binding",
                    )?;
                    let db = Arc::clone(&self.db);
                    let resolver = Arc::clone(&self.resolver);
                    let binding = binding.clone();
                    let integration = name.to_owned();
                    let integration_id = extension.id;
                    let supply: oath_extensions::mcp::auth::CredentialSupplier =
                        Arc::new(oath_extensions::mcp::auth::KeySupply(move || {
                            if !holds_secrets_use(&db, subject, integration_id) {
                                return Err(McpError::Credential(
                                    "the session no longer holds secrets.use for this integration"
                                        .into(),
                                ));
                            }
                            oath_execution::credential::resolve_stored(
                                &db,
                                resolver.as_ref(),
                                &binding,
                                &integration,
                            )
                            .map_err(|e| McpError::Credential(e.to_string()))
                        }));
                    Some((config.header.clone(), supply))
                }
            }
        };
        Ok(Arc::new(HttpTransport::new(url, http, credential)))
    }

    /// The transport to an editor's remote server, sending the headers held
    /// for its session at each request while the session's
    /// `IntegrationSession` holds `secrets.use` for it, as a configured
    /// credential is sent. A server whose headers this process does not hold
    /// sends none.
    fn editor_remote(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        extension: &Extension,
        url: String,
        http: Arc<dyn HttpClient>,
    ) -> RuntimeResult<Arc<dyn Transport>> {
        let key = (session_id, extension.id);
        let holds_any = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key);
        let transport = HttpTransport::new(url, http, None);
        if !holds_any {
            return Ok(Arc::new(transport));
        }
        let subject = GrantSubject::IntegrationSession {
            integration_id: extension.id,
            session_id,
        };
        self.grant_secrets_use(
            subject,
            principal_id,
            extension.id,
            "the person's editor gave this server's headers for the session",
        )?;
        let db = Arc::clone(&self.db);
        let held = Arc::clone(&self.held);
        let integration_id = extension.id;
        let supplier: oath_extensions::mcp::http::HeaderSupplier = Arc::new(move || {
            if !holds_secrets_use(&db, subject, integration_id) {
                return Err(McpError::Credential(
                    "the session no longer holds secrets.use for this integration".into(),
                ));
            }
            Ok(held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&key)
                .map(|headers| {
                    headers
                        .iter()
                        .map(|(name, value)| {
                            (name.clone(), Secret::new(value.expose_to_send().to_owned()))
                        })
                        .collect()
                })
                .unwrap_or_default())
        });
        Ok(Arc::new(transport.with_headers(supplier)))
    }

    /// The credential the remote agent `agent`'s configuration names, if it
    /// names one, resolved at each request while `session_id`'s
    /// `IntegrationSession` holds `secrets.use` for it, as an MCP server's is:
    /// the header it is sent in, and how it is found.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the grant cannot be recorded.
    pub(crate) fn remote_agent_credential(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        agent: &oath_core::remote_agent::RemoteAgent,
    ) -> RuntimeResult<Option<(Option<String>, oath_extensions::a2a::CredentialSupplier)>> {
        let Some(binding) = agent.config.credential.clone() else {
            return Ok(None);
        };
        let subject = GrantSubject::IntegrationSession {
            integration_id: agent.extension_id,
            session_id,
        };
        self.grant_secrets_use(
            subject,
            principal_id,
            agent.extension_id,
            "the remote agent's configuration names this credential binding",
        )?;
        let db = Arc::clone(&self.db);
        let resolver = Arc::clone(&self.resolver);
        let name = agent.name.clone();
        let integration_id = agent.extension_id;
        let supplier: oath_extensions::a2a::CredentialSupplier = Arc::new(move || {
            if !holds_secrets_use(&db, subject, integration_id) {
                return Err(
                    "the session no longer holds secrets.use for this remote agent".to_owned(),
                );
            }
            oath_execution::credential::resolve_stored(&db, resolver.as_ref(), &binding, &name)
                .map_err(|e| e.to_string())
        });
        Ok(Some((agent.config.header.clone(), supplier)))
    }

    /// Mint `secrets.use` for `subject`, over its integration, unless it
    /// already holds it, saying `why`.
    fn grant_secrets_use(
        &self,
        subject: GrantSubject,
        principal_id: PrincipalId,
        integration_id: ExtensionId,
        why: &str,
    ) -> RuntimeResult<()> {
        if holds_secrets_use(&self.db, subject, integration_id) {
            return Ok(());
        }
        let grant = CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id,
            subject,
            capability: secrets_use(),
            resource_scope: ResourceScope::integration(integration_id),
            constraints: GrantConstraints::default(),
            issued_by: GrantIssuer::Policy {
                rule_id: BUILT_IN_CREDENTIAL_RULE,
            },
            reason: why.to_owned(),
            parent_grant_id: None,
            lifetime: GrantLifetime::Session,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                self.clock.now(),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(principal_id)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
        )?;
        Ok(())
    }

    /// Call `remote_name` on `connection` with `arguments`, within the call
    /// timeout, storing what its answer carries that is not text classed
    /// `sensitivity`, its integration's; relist the catalog if the server said
    /// it changed.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Timeout`] for a call that did not answer in
    /// time, and [`CapabilityError::ProcessFailed`] for one the server
    /// refused or that reported an error, each [`Failed`], answered when the
    /// server's words are in it.
    pub async fn call(
        &self,
        session_id: SessionId,
        connection: &Arc<Connection>,
        extension: &Extension,
        remote_name: &str,
        arguments: serde_json::Value,
        sensitivity: Sensitivity,
    ) -> Result<CallOutcome, Box<Failed>> {
        let result = connection
            .call_tool(
                remote_name,
                arguments,
                oath_extensions::mcp::client::CALL_TIMEOUT,
            )
            .await;
        // A call given up on or cut off leaves the connection at an unknown
        // place in its stream, part of an answer perhaps still to come, so it
        // is not used again: the next need connects afresh, starting a local
        // server again.
        self.after(session_id, connection, extension, &result).await;
        let result = result.map_err(|e| Failed::of(&e, failed(&e)))?;
        self.outcome(result, sensitivity)
    }

    /// The OAuth session of `extension`, the integration `name` configured
    /// by `config`, when its credential is an active `OAUTH` binding of it:
    /// a remote server's, never an editor's.
    fn oauth_session(
        &self,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
    ) -> Option<crate::mcp_sign_in::McpSession> {
        if config.transport != IntegrationTransport::Http
            || extension.source == ExtensionSource::Editor
        {
            return None;
        }
        let url = config.url.as_deref()?;
        let binding = config.credential.as_deref()?;
        let stored = oath_store::repository::credential::find(&self.db.reader().ok()?, binding)
            .ok()
            .flatten()
            .filter(|b| {
                b.status == oath_core::inference::CredentialStatus::Active
                    && b.credential_type == oath_core::inference::CredentialType::OAuth
            })?;
        let target = crate::mcp_sign_in::McpTarget::of(extension.id, name, url, &stored).ok()?;
        let sessions = crate::mcp_sign_in::sessions_of(&self.sessions).ok()?;
        Some(crate::mcp_sign_in::McpSession::new(sessions, target))
    }

    /// Whether a call to `extension` needs its person to sign in, or to
    /// consent to more, before anything of it is sent: its session is not kept
    /// or no longer matches the configuration, read from its record and never
    /// its tokens; or a connection, which sends the session's token at
    /// `initialize`, is refused as needing one. `None` for an integration that
    /// signs in to nothing, and for any other failure, which the call itself
    /// meets and reports. A connection made here is the one the call then uses.
    pub async fn sign_in_need(
        &self,
        context: &CapabilityContext,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
    ) -> Option<CapabilityError> {
        let session = self.oauth_session(extension, name, config)?;
        let target = session.target().clone();
        let sessions = crate::mcp_sign_in::sessions_of(&self.sessions).ok()?;
        let state = crate::mcp_sign_in::state(&sessions, &target).ok()?;
        if !state.signed_in || !state.current {
            let why = if state.signed_in {
                "the session kept was signed in for another URL, issuer or client than the \
                 integration's configuration names now"
            } else {
                "it is not signed in"
            };
            let wanted = crate::mcp_sign_in::wanted(&sessions, &target);
            return Some(CapabilityError::SignInNeeded {
                integration: name.to_owned(),
                scopes: wanted.scopes,
                detail: oath_extensions::mcp::auth::SignInNeeded {
                    integration: name.to_owned(),
                    reason: if state.signed_in {
                        oath_extensions::mcp::auth::SignInReason::Stale
                    } else {
                        oath_extensions::mcp::auth::SignInReason::NotSignedIn
                    },
                    scopes: Vec::new(),
                    challenge: oath_extensions::mcp::auth::Challenge::default(),
                    detail: why.to_owned(),
                }
                .to_string(),
            });
        }
        match self
            .connection(context, extension, name, config, Launching::Listing)
            .await
        {
            Err(need @ CapabilityError::SignInNeeded { .. }) => Some(need),
            _ => None,
        }
    }

    /// Keep the scopes a server asked a sign-in for, when `error` is its
    /// need for more consent or names the scope a refusal wants: what the next
    /// sign-in asks for, from the terminal or a client. A record that cannot be
    /// written is logged; the call's own failure stands.
    async fn keep_asked(
        &self,
        extension: &Extension,
        name: &str,
        config: &IntegrationConfig,
        error: &McpError,
    ) {
        let McpError::SignInNeeded(need) = error else {
            return;
        };
        if need.scopes.is_empty() {
            return;
        }
        let Some(session) = self.oauth_session(extension, name, config) else {
            return;
        };
        if let Err(error) = session.ask_for(&need.scopes).await {
            tracing::warn!(%error, integration = %name,
                "the scopes the server asked for could not be kept for the next sign-in");
        }
    }

    /// As [`Self::keep_asked`], for a call to the stored integration of
    /// `extension`.
    async fn keep_asked_for(&self, extension: &Extension, error: &McpError) {
        if !matches!(error, McpError::SignInNeeded(_)) {
            return;
        }
        let stored = match self.db.reader() {
            Ok(reader) => oath_store::repository::extension::get_integration(&reader, extension.id)
                .ok()
                .flatten(),
            Err(_) => None,
        };
        let Some(stored) = stored else {
            return;
        };
        self.keep_asked(extension, &stored.name, &stored.config, error)
            .await;
    }

    /// Drop the session's connection to `extension_id` if it is still
    /// `connection`, stopping its local server.
    async fn forget(
        &self,
        session_id: SessionId,
        extension_id: ExtensionId,
        connection: &Arc<Connection>,
    ) {
        let slot = self.slot(session_id, extension_id);
        let mut held = slot.lock().await;
        if held
            .as_ref()
            .is_some_and(|entry| Arc::ptr_eq(&entry.client, connection))
            && let Some(entry) = held.take()
        {
            stop(entry).await;
        }
    }

    fn outcome(
        &self,
        result: CallResult,
        sensitivity: Sensitivity,
    ) -> Result<CallOutcome, Box<Failed>> {
        let mut lines = Vec::new();
        let mut artifacts = Vec::new();
        let mut content = Vec::new();
        let mut links = Vec::new();
        for item in result.content {
            match item {
                ContentItem::Text(text) => {
                    lines.push(text.clone());
                    content.push(ContentValue::Text { text });
                }
                ContentItem::ResourceLink { uri } => {
                    lines.push(format!("[resource {uri}]"));
                    links.push(uri.clone());
                    content.push(ContentValue::Resource { uri, text: None });
                }
                ContentItem::Image { data, mime_type } | ContentItem::Audio { data, mime_type } => {
                    let id = self.store(&data, &mime_type, sensitivity)?;
                    lines.push(format!("[{mime_type} stored as artifact {id}]"));
                    artifacts.push(id);
                    content.push(ContentValue::Artifact {
                        artifact_id: id,
                        media_type: mime_type,
                        uri: None,
                    });
                }
                ContentItem::Resource {
                    uri,
                    mime_type,
                    text,
                    blob,
                } => match (text, blob) {
                    (Some(text), _) => {
                        lines.push(format!("[resource {uri}]\n{text}"));
                        content.push(ContentValue::Resource {
                            uri,
                            text: Some(text),
                        });
                    }
                    (None, Some(blob)) => {
                        let mime = mime_type.unwrap_or_else(|| "application/octet-stream".into());
                        let id = self.store(&blob, &mime, sensitivity)?;
                        lines.push(format!("[resource {uri}, {mime}, stored as artifact {id}]"));
                        artifacts.push(id);
                        content.push(ContentValue::Artifact {
                            artifact_id: id,
                            media_type: mime,
                            uri: Some(uri),
                        });
                    }
                    (None, None) => {
                        lines.push(format!("[resource {uri}]"));
                        content.push(ContentValue::Resource { uri, text: None });
                    }
                },
            }
        }
        if let Some(structured) = &result.structured {
            lines.push(structured.to_string());
        }
        // Every item stored, the call's outcome naming them not yet
        // committed: a host killed here leaves them named by nothing, which a
        // start past the collection's grace removes.
        if !artifacts.is_empty() {
            oath_core::failpoint!("mcp.result_stored");
        }
        let observation = lines.join("\n");
        // The tool's answer, marked an error: the call failed, and what the
        // server said is still its answer, which the caller is shown.
        if result.is_error {
            return Err(Box::new(Failed {
                error: CapabilityError::ProcessFailed {
                    detail: format!("the tool reported an error: {observation}"),
                },
                answered: true,
                artifacts,
            }));
        }
        Ok(CallOutcome {
            observation,
            structured: result.structured,
            artifacts,
            content,
            links,
        })
    }

    fn store(
        &self,
        base64: &str,
        mime_type: &str,
        sensitivity: Sensitivity,
    ) -> Result<ArtifactId, CapabilityError> {
        // The server answered, so the call ran: a result that cannot be kept
        // leaves its effect done and unrecorded, not undone.
        let bytes = decode_base64(base64).ok_or_else(|| CapabilityError::Interrupted {
            detail: "the server answered with media that is not base64; whether the call did \
                     what was asked is not known"
                .into(),
        })?;
        let mime: String = mime_type
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(127)
            .collect();
        Ok(self
            .artifacts
            .put(
                &bytes,
                PutRequest::new(oath_core::artifact::ArtifactKind::Blob, mime)
                    .sensitivity(sensitivity),
            )?
            .id)
    }

    /// The processes of the session's local servers still running: what
    /// [`Self::close_session`] stops, and so what the session's deletion
    /// ends first rather than refusing for (as built after the sweep). A server
    /// still starting is not among them, its slot being held: the deletion is
    /// refused for it, as for any process it cannot account for.
    pub fn local_servers(&self, session_id: SessionId) -> Vec<oath_core::ids::ProcessId> {
        let slots: Vec<Slot> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((session, _), _)| *session == session_id)
            .map(|(_, slot)| Arc::clone(slot))
            .collect();
        slots
            .iter()
            .filter_map(|slot| {
                let entry = slot.try_lock().ok()?;
                let local = entry.as_ref()?.local.as_ref()?;
                local.control.ending().is_none().then_some(local.process_id)
            })
            .collect()
    }

    /// As [`Self::local_servers`], each with the integration it serves:
    /// what a restore's plan names its archive ending.
    pub fn local_server_integrations(
        &self,
        session_id: SessionId,
    ) -> Vec<(ExtensionId, oath_core::ids::ProcessId)> {
        let slots: Vec<(ExtensionId, Slot)> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((session, _), _)| *session == session_id)
            .map(|((_, integration), slot)| (*integration, Arc::clone(slot)))
            .collect();
        slots
            .iter()
            .filter_map(|(integration, slot)| {
                let entry = slot.try_lock().ok()?;
                let local = entry.as_ref()?.local.as_ref()?;
                local
                    .control
                    .ending()
                    .is_none()
                    .then_some((*integration, local.process_id))
            })
            .collect()
    }

    /// End the session's connections and stop its local servers, as the
    /// session closes. Returns once each server's end is recorded.
    pub async fn close_session(&self, session_id: SessionId) {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(session, _), _| *session != session_id);
        self.locals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(session, _), _| *session != session_id);
        self.starts()
            .retain(|(session, _), _| *session != session_id);
        let slots: Vec<Slot> = {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let closing: Vec<_> = slots
                .keys()
                .filter(|(session, _)| *session == session_id)
                .copied()
                .collect();
            closing.iter().filter_map(|key| slots.remove(key)).collect()
        };
        for slot in slots {
            if let Some(entry) = slot.lock().await.take() {
                stop(entry).await;
            }
        }
    }

    /// Stop every local server, as the host stops. Returns once each end is
    /// recorded; a host's restart finds one it could not record `LOST`.
    pub async fn shutdown(&self) {
        let slots: Vec<Slot> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        for slot in slots {
            if let Some(entry) = slot.lock().await.take() {
                stop(entry).await;
            }
        }
    }

    /// How long a server is given to start and initialize. **Provisional.**
    #[must_use]
    pub const fn start_timeout() -> Duration {
        oath_extensions::mcp::client::INITIALIZE_TIMEOUT
    }
}

/// Why a child agent's call does not start `name`'s local server, whose
/// configuration declares network or secrets: its launch asks for the server's
/// own grants, which lets only a root agent ask for, so its root's call starts
/// it, and a child's calls then reach it.
#[must_use]
pub fn child_launch_refused(name: &str) -> String {
    format!(
        "the local server `{name}` declares network or secrets, which its launch asks its \
         person for, and a child agent's call never starts it: a call of the root agent's \
         starts it, and a child's calls then reach it while it runs"
    )
}

/// Revoke a local server's process's own grants, `why`, each still active, in one
/// commit; a record that cannot be committed is logged, the process's end
/// ending them in its own.
fn revoke_own(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    session_id: SessionId,
    process_id: oath_core::ids::ProcessId,
    why: &str,
) {
    let Ok(reader) = db.reader() else {
        return;
    };
    let active = grant_repo::list_active_for_subject(&reader, GrantSubject::Process(process_id))
        .unwrap_or_default();
    if active.is_empty() {
        return;
    }
    let now = clock.now();
    let batch = active
        .into_iter()
        .map(|grant| {
            (
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    now,
                    DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: why.to_owned(),
                    }),
                )
                .principal(grant.principal_id)
                .session(session_id)
                .build(),
                vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
            )
        })
        .collect();
    if let Err(error) = writer.commit_all(batch) {
        tracing::warn!(%error, "a stopped local server's own grants could not be revoked");
    }
}

/// The refusal of a call whose integration was disabled while its
/// connection was being made: nothing of it sent.
fn disabled_meanwhile(name: &str) -> CapabilityError {
    CapabilityError::NotFound {
        detail: format!(
            "integration {name} was disabled while this call's connection was being made, so \
             nothing was sent, and a server started for it was stopped"
        ),
    }
}

/// End a connection: a local server's whole sandbox is stopped, and this
/// returns once its end, with its standard error as an artifact, is
/// recorded.
async fn stop(entry: Entry) {
    if let Some(local) = entry.local {
        local.control.stop();
        local.control.ended().await;
    }
}

/// An integration's OAuth session as its transport's credential supply:
/// read only while the `IntegrationSession` holds `secrets.use`, renewed
/// once when the server refuses it, and a refusal nothing cures surfaced as
/// needing a sign-in, for which the call is held until the person signs in.
struct OAuthSupply {
    session: crate::mcp_sign_in::McpSession,
    db: Arc<Database>,
    subject: GrantSubject,
    integration_id: ExtensionId,
    /// The scopes the session was last read with, for a `403`'s new
    /// consent.
    granted: std::sync::Mutex<Vec<String>>,
}

impl OAuthSupply {
    fn held(&self) -> Result<(), McpError> {
        if holds_secrets_use(&self.db, self.subject, self.integration_id) {
            Ok(())
        } else {
            Err(McpError::Credential(
                "the session no longer holds secrets.use for this integration".into(),
            ))
        }
    }

    fn keep(&self, granted: Vec<String>) {
        *self
            .granted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = granted;
    }

    fn needed(
        &self,
        reason: oath_extensions::mcp::auth::SignInReason,
        detail: String,
        scopes: Vec<String>,
        challenge: oath_extensions::mcp::auth::Challenge,
    ) -> McpError {
        McpError::SignInNeeded(Box::new(oath_extensions::mcp::auth::SignInNeeded {
            integration: self.session.target().integration.clone(),
            reason,
            scopes,
            challenge,
            detail,
        }))
    }

    fn access_error(&self, error: crate::mcp_sign_in::AccessError) -> McpError {
        match error {
            crate::mcp_sign_in::AccessError::NeedsSignIn { reason, detail } => self.needed(
                reason,
                detail,
                Vec::new(),
                oath_extensions::mcp::auth::Challenge::default(),
            ),
            crate::mcp_sign_in::AccessError::Unavailable(why) => McpError::Credential(why),
        }
    }
}

#[async_trait::async_trait]
impl oath_extensions::mcp::auth::CredentialSupply for OAuthSupply {
    async fn credential(&self) -> Result<Secret, McpError> {
        self.held()?;
        let (token, granted) = self
            .session
            .access_granted()
            .await
            .map_err(|e| self.access_error(e))?;
        self.keep(granted);
        Ok(token)
    }

    async fn refused(
        &self,
        sent: &Secret,
        _challenge: &oath_extensions::mcp::auth::Challenge,
    ) -> Result<(), McpError> {
        self.held()?;
        let (_, granted) = self
            .session
            .refused(sent)
            .await
            .map_err(|e| self.access_error(e))?;
        self.keep(granted);
        Ok(())
    }

    fn refused_again(&self, challenge: oath_extensions::mcp::auth::Challenge) -> McpError {
        let scopes = challenge.scopes();
        self.needed(
            oath_extensions::mcp::auth::SignInReason::Refused,
            "the server refused its session's access token after it was renewed".to_owned(),
            scopes,
            challenge,
        )
    }

    fn more_scope(&self, challenge: oath_extensions::mcp::auth::Challenge) -> McpError {
        // The scopes granted and those the challenge asks: never asked by
        // the host on its own.
        let mut scopes = self
            .granted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for scope in challenge.scopes() {
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        self.needed(
            oath_extensions::mcp::auth::SignInReason::MoreConsent,
            format!(
                "the server asks for more consent, the scopes {}; a new sign-in asks for {}",
                challenge.scope.as_deref().unwrap_or("it did not name"),
                scopes.join(" ")
            ),
            scopes,
            challenge,
        )
    }
}

fn secrets_use() -> oath_core::capability::Capability {
    "secrets.use"
        .parse()
        .expect("secrets.use is a valid capability")
}

/// Whether `subject` holds an active `secrets.use` over `integration_id`.
fn holds_secrets_use(db: &Database, subject: GrantSubject, integration_id: ExtensionId) -> bool {
    let wanted = ResourceScope::integration(integration_id);
    db.reader()
        .ok()
        .and_then(|reader| grant_repo::list_active_for_subject(&reader, subject).ok())
        .is_some_and(|grants| {
            grants.iter().any(|g| {
                g.capability == secrets_use()
                    && g.status == GrantStatus::Active
                    && g.resource_scope.contains(&wanted)
            })
        })
}

/// Standard base64, padded, strictly: anything else is `None`. Media from a
/// server is decoded before it is stored, never kept as text.
pub use oath_extensions::encoding::decode_base64;
