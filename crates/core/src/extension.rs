//! Extensions: declarative skills, executable skills and external
//! integrations.
//!
//! An extension's text and annotations are a third party's words and never
//! grant authority; its records say what it is, where it came from and whether
//! a person let it take part. What it may do is the broker's to decide.

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::ids::{AgentId, ExtensionId, SessionId, TaskId, WorkspaceId};
use crate::time::Timestamp;

/// What an extension is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtensionClass {
    /// A `SKILL.md` and its files: text an agent may read, never code it runs
    /// by itself.
    DeclarativeSkill,
    /// A skill with typed exports run in its own environment.
    ExecutableSkill,
    /// An MCP server.
    ExternalIntegration,
    /// A runtime plugin: privileged code a person installs and enables,
    /// run out of process behind a typed interface.
    RuntimePlugin,
}

/// Where an extension was read. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtensionSource {
    /// The system configuration directory.
    System,
    /// The person's configuration directory.
    User,
    /// A trusted project's `.oath/`.
    Project,
    /// An editor, through the ACP adapter, for one session: an MCP server
    /// the editor passed.
    Editor,
}

/// Whether an extension takes part. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtensionStatus {
    /// Found, and may take part where its source allows without an enable.
    Available,
    /// A person enabled it, at the digest they saw.
    Enabled,
    /// A person disabled it, or its digest no longer matches what they
    /// enabled.
    Disabled,
}

/// An extension's fully-qualified identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionIdentity {
    /// What it is.
    pub class: ExtensionClass,
    /// Who published it: the configuration's own label, never a grant.
    pub publisher: String,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The digest of its canonical content, tagged with its algorithm.
    pub digest: ContentDigest,
}

impl ExtensionIdentity {
    /// `publisher/name@version`, writes it.
    #[must_use]
    pub fn qualified(&self) -> String {
        format!("{}/{}@{}", self.publisher, self.name, self.version)
    }
}

/// A stored extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Extension {
    /// Its opaque identity.
    pub id: ExtensionId,
    /// What was last found at its location.
    pub identity: ExtensionIdentity,
    /// Where it was read from.
    pub source: ExtensionSource,
    /// The canonical path it was read from.
    pub location: String,
    /// A project's root, exactly for [`ExtensionSource::Project`].
    pub workspace_id: Option<WorkspaceId>,
    /// The session an editor's extension is for, exactly for
    /// [`ExtensionSource::Editor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Whether it takes part.
    pub status: ExtensionStatus,
    /// The digest a person enabled: a project's or an editor's code at the
    /// digest it was found with, a runtime plugin at its installed one.
    pub enabled_digest: Option<ContentDigest>,
    /// An executable skill's or a runtime plugin's installed version, which
    /// is what runs (installed and active are distinct).
    pub installed_identity: Option<ExtensionIdentity>,
    /// When it was first recorded.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

impl Extension {
    /// Refuse a record the domain does not allow.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if (self.source == ExtensionSource::Project) != self.workspace_id.is_some() {
            return malformed(
                "extension.workspace_id",
                "a project's extension names its root, and only a project's does",
            );
        }
        if (self.source == ExtensionSource::Editor) != self.session_id.is_some() {
            return malformed(
                "extension.session_id",
                "an editor's extension names its session, and only an editor's does",
            );
        }
        if self.source == ExtensionSource::Editor
            && self.identity.class != ExtensionClass::ExternalIntegration
        {
            return malformed("extension.source", "an editor passes MCP servers only");
        }
        if self.identity.class == ExtensionClass::RuntimePlugin
            && !matches!(self.source, ExtensionSource::System | ExtensionSource::User)
        {
            return malformed(
                "extension.source",
                "a runtime plugin is read from the system's or the person's configuration only",
            );
        }
        if self.installed_identity.is_some()
            && !matches!(
                self.identity.class,
                ExtensionClass::ExecutableSkill | ExtensionClass::RuntimePlugin
            )
        {
            return malformed(
                "extension.installed_identity",
                "only an executable skill or a runtime plugin is installed",
            );
        }
        let needs_digest = matches!(
            self.source,
            ExtensionSource::Project | ExtensionSource::Editor
        ) || self.identity.class == ExtensionClass::RuntimePlugin;
        if self.status == ExtensionStatus::Enabled && needs_digest && self.enabled_digest.is_none()
        {
            return malformed(
                "extension.enabled_digest",
                "an enabled extension that needs a person's act records the digest they enabled",
            );
        }
        if self.identity.name.is_empty() || self.location.is_empty() {
            return malformed("extension", "an extension has a name and a location");
        }
        Ok(())
    }

    /// Whether it takes part now: a system or user extension unless disabled; a
    /// project's declarative skill unless disabled; a project's or an editor's
    /// executable skill or integration only once enabled at the digest it has;
    /// and a runtime plugin, from any source, only once enabled at the digest
    /// of the version installed, which is what runs.
    #[must_use]
    pub fn takes_part(&self) -> bool {
        if self.identity.class == ExtensionClass::RuntimePlugin {
            return self.status == ExtensionStatus::Enabled
                && self.installed_identity.as_ref().is_some_and(|installed| {
                    self.enabled_digest.as_ref() == Some(&installed.digest)
                });
        }
        match (self.source, self.status) {
            (_, ExtensionStatus::Disabled) => false,
            (ExtensionSource::Editor, status) => {
                status == ExtensionStatus::Enabled
                    && self.enabled_digest.as_ref() == Some(&self.identity.digest)
            }
            (ExtensionSource::Project, status)
                if self.identity.class != ExtensionClass::DeclarativeSkill =>
            {
                status == ExtensionStatus::Enabled
                    && self.enabled_digest.as_ref() == Some(&self.identity.digest)
            }
            _ => true,
        }
    }
}

/// How an MCP server is reached. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IntegrationTransport {
    /// A local server, over its standard input and output.
    Stdio,
    /// A remote server, over streamable HTTP.
    Http,
}

/// What an MCP tool may do, as a person classified it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ToolClassification {
    /// Reads only, authorized as `integration.mcp.read`.
    Read,
    /// Anything else, authorized as `integration.mcp.write`; the default.
    Write,
}

/// What of the session's workspace a local server's configuration asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceRequest {
    /// Nothing.
    #[default]
    None,
    /// Read-only, where the root agent may read.
    Read,
    /// Read-write, where the root agent may write.
    Write,
}

/// What its person lets a server their editor passed do, said as they enable it: nothing beyond what it is
/// run from, where they say nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EditorServerReach {
    /// Read its session's folder, and what its command names besides.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read: bool,
    /// Write in its session's folder, which it then reads too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write: bool,
    /// Reach any site of the web.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web: bool,
    /// Reach any machine of their own network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_network: bool,
}

impl EditorServerReach {
    /// What it is asking to see of its session's folder.
    #[must_use]
    pub const fn workspace(self) -> WorkspaceRequest {
        match (self.read, self.write) {
            (_, true) => WorkspaceRequest::Write,
            (true, false) => WorkspaceRequest::Read,
            (false, false) => WorkspaceRequest::None,
        }
    }

    /// What it may reach beyond its sandbox.
    #[must_use]
    pub const fn network(self) -> crate::egress::OpenNetwork {
        crate::egress::OpenNetwork {
            web: self.web,
            own_network: self.own_network,
        }
    }

    /// Whether it sees what its command names outside its session's folder.
    #[must_use]
    pub const fn sees_what_it_names(self) -> bool {
        self.read || self.write
    }
}

/// An MCP integration's configuration, as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationConfig {
    /// How it is reached.
    pub transport: IntegrationTransport,
    /// A local server's argv, never a shell string.
    pub command: Vec<String>,
    /// A local server's install directory, mounted read-only.
    pub directory: Option<String>,
    /// A remote server's endpoint.
    pub url: Option<String>,
    /// A credential binding's name, for a remote server.
    pub credential: Option<String>,
    /// The header a credential is sent in; a bearer token when unset.
    pub header: Option<String>,
    /// A description of its own, used before the server's.
    pub description: Option<String>,
    /// What of the workspace a local server sees.
    pub workspace: WorkspaceRequest,
    /// Remote tool names classified read; every other is write.
    pub read: Vec<String>,
    /// Remote tool names offered; `*` matches every one.
    pub include: Vec<String>,
    /// Remote tool names never offered.
    pub exclude: Vec<String>,
    /// Whether its server's resources and resource templates are listed,
    /// found and read; `resources = false` hides them. Shown by default, and
    /// absent from a stored configuration that shows them, so one recorded
    /// before this key existed reads back with its own bytes.
    #[serde(default = "shown", skip_serializing_if = "is_shown")]
    pub resources: bool,
    /// Whether its server's prompts are listed and offered to the person;
    /// `prompts = false` hides them. As [`Self::resources`].
    #[serde(default = "shown", skip_serializing_if = "is_shown")]
    pub prompts: bool,
    /// What its person says of the data it holds: `data = "private"` makes
    /// it a private source, whose results taint the task that reads them.
    /// Unmarked when absent, and absent from a stored configuration that is
    /// unmarked, so one recorded before this key existed reads back with its
    /// own bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataClass>,
    /// A local server's declared network and secret references: asked for at
    /// each launch, and empty for a remote server, whose network is its own.
    /// Its two keys are absent from a stored configuration that declares
    /// nothing, so one recorded before these keys existed reads back with its
    /// own bytes.
    #[serde(flatten)]
    pub declared: LaunchDeclaration,
    /// A local server's `pin`: globs, in `protected_paths`' syntax and
    /// relative to its `directory`, naming the files beside its program a
    /// project's integration's digest covers, a server's own sources. Absent
    /// from a stored configuration that pins nothing, so one recorded before
    /// this key existed reads back with its own bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin: Vec<String>,
}

/// One file of a project's local MCP server's program, as its integration's
/// digest covers it: the file its `command[0]` resolves to, a script an
/// argument names, or a file its `pin` names. What lets a launch say which file
/// changed since a person enabled it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramFile {
    /// Its path, relative to the project's root.
    pub path: String,
    /// The digest of its content.
    pub digest: ContentDigest,
}

/// What a local MCP server's configuration or an executable skill's
/// manifest declares its launched process may reach and hold: `network`,
/// destinations in [`crate::egress::NetworkDestination`]'s form,
/// `local_network`, those of its person's own network, and `env`, each variable mapped to the name of a `process:<name>` credential binding,
/// which only the system's or the person's `credentials.toml` declares.
///
/// A declaration grants nothing: it is shown to a person when they enable or
/// install the extension, covered by its digest, and each launch asks for what
/// it declares through per-process grants, `network.connect`, `network.lan` and
/// `secrets.use` asked unless a person's standing answer waives them, and `secrets.reveal`
/// never waived. A binding that declares destinations gives the process a
/// stand-in, whose destinations join its network as an `exec`'s do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct LaunchDeclaration {
    /// Where its process may connect, through its egress gateway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<crate::egress::NetworkDestination>,
    /// Where on its person's own network it may, through the same gateway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_network: Vec<crate::egress::NetworkDestination>,
    /// Its environment variables, each naming the `process:<name>` binding
    /// put in it, by the binding's name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
}

impl LaunchDeclaration {
    /// Whether it declares nothing: a launch that asks for nothing of its
    /// own.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.network.is_empty() && self.local_network.is_empty() && self.env.is_empty()
    }
}

/// What an integration's person says of the data it holds: its configuration's
/// `data`. Data classes, a closed list: `PRIVATE` alone; an integration that
/// says nothing is unmarked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DataClass {
    /// `data = "private"`: what it holds is the person's own, and a task
    /// that reads it is tainted (`TaintKind::PrivateData`).
    Private,
}

/// Whether reading from an integration of `data` taints the task that reads
/// it: an integration marked private, whichever configuration marked it. A
/// project's integration takes part only once a person enabled it at its
/// digest, which covers the marking.
#[must_use]
pub fn taints_on_read(data: Option<DataClass>) -> bool {
    data == Some(DataClass::Private)
}

/// How an artifact the host stores from the answer of a source of `data`
/// is classed: what a source marked private holds is the person's own, "user or
/// workspace content that should not leave the host by default", so
/// `SENSITIVE`; anything else's `NORMAL`. Whichever configuration marked it, as
/// for [`taints_on_read`]: a marking only restricts.
#[must_use]
pub fn stored_sensitivity(data: Option<DataClass>) -> crate::sensitivity::Sensitivity {
    if data == Some(DataClass::Private) {
        crate::sensitivity::Sensitivity::Sensitive
    } else {
        crate::sensitivity::Sensitivity::Normal
    }
}

/// Whether a task tainted by private data may send to an integration of
/// `data`, read from `source`, without its person being asked on the
/// taint's account: only one the system's or the person's own configuration
/// marks private.
///
/// A project's `data = "private"`
/// taints what reads from it, as the person enabled it, and never makes the
/// project's destination one a tainted task's writes reach unasked, since that
/// would be a repository's file loosening a question; an editor's server is
/// never marked. So at every layer the marking only restricts.
#[must_use]
pub fn keeps_private(source: ExtensionSource, data: Option<DataClass>) -> bool {
    data == Some(DataClass::Private)
        && matches!(source, ExtensionSource::System | ExtensionSource::User)
}

/// A server's resources and prompts are shown unless a person hid them.
/// **Provisional**: every read still asks under the built-in rule, and a prompt
/// is the person's own act.
const fn shown() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference.
const fn is_shown(value: &bool) -> bool {
    *value
}

impl IntegrationConfig {
    /// How a remote tool is classified: read only when a person said so,
    /// whatever the server's annotations claim.
    #[must_use]
    pub fn classify(&self, remote_name: &str) -> ToolClassification {
        if self.read.iter().any(|name| name == remote_name) {
            ToolClassification::Read
        } else {
            ToolClassification::Write
        }
    }

    /// Whether a remote tool passes the filters.
    #[must_use]
    pub fn offers(&self, remote_name: &str) -> bool {
        let named = |list: &[String]| list.iter().any(|n| n == "*" || n == remote_name);
        named(&self.include) && !named(&self.exclude)
    }
}

/// A stored integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Integration {
    /// The extension it is.
    pub extension_id: ExtensionId,
    /// Its configured name, the `<name>` of `integration:mcp/<name>`.
    pub name: String,
    /// Its configuration, as read.
    pub config: IntegrationConfig,
    /// How many times its catalog has been listed; 0 before the first.
    pub catalog_version: u64,
    /// The protocol revision its server agreed to, once it has.
    pub protocol_version: Option<String>,
    /// The description its server gave at initialization, cut.
    pub server_description: Option<String>,
    /// A project's local server's program, each file as its digest covers
    /// it at the last discovery; empty for any other integration, and for a
    /// project's whose program lies under `/usr` and whose arguments and pins
    /// name nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub program: Vec<ProgramFile>,
}

/// One tool of an integration's catalog.
///
/// A tool is offered only at a definition a person accepted: its
/// `definition_digest` is the digest of what its server last listed, and its
/// `accepted_digest` the one accepted. One whose two differ is
/// [`Self::held_back`]: offered to no model, called by none, until a person
/// accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationTool {
    /// Its integration.
    pub extension_id: ExtensionId,
    /// The server's name for it.
    pub remote_name: String,
    /// The name a model calls it by.
    pub local_name: String,
    /// The server's description, cut.
    pub description: String,
    /// Its input schema, as the server gave it, bounded as it is stored for
    /// a model.
    pub input_schema: serde_json::Value,
    /// The server's annotations: advisory, never a grant.
    pub annotations: serde_json::Value,
    /// How a person classified it.
    pub classification: ToolClassification,
    /// The catalog version it was last listed in.
    pub catalog_version: u64,
    /// Whether its server still lists it.
    pub available: bool,
    /// The digest of its definition as its server last listed it: BLAKE3
    /// over its remote name, its description and its input schema as the
    /// server sent them, canonically encoded, its annotations left out. `None`
    /// for a tool last listed before definitions were digested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_digest: Option<ContentDigest>,
    /// The digest of the definition a person accepted it at, or the first
    /// listing its integration ever recorded accepted as it stood. `None`
    /// for a tool no one has accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_digest: Option<ContentDigest>,
    /// The definition accepted, as it was stored for a model then, so a
    /// person deciding on a changed one is shown the two side by side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<ToolDefinition>,
}

impl IntegrationTool {
    /// Whether the tool is held back: its definition is not the one a person
    /// accepted, because its server changed it since or listed it after its
    /// integration's tools were first accepted. A tool last listed before
    /// definitions were digested, with neither digest, is not: it was offered
    /// as it stands, and its first listing since is accepted as it stands. One
    /// with a digest accepted and none listed cannot be judged and is held
    /// back.
    #[must_use]
    pub fn held_back(&self) -> bool {
        match (&self.definition_digest, &self.accepted_digest) {
            (None, None) => false,
            (Some(listed), Some(accepted)) => listed != accepted,
            (Some(_), None) | (None, Some(_)) => true,
        }
    }
}

/// A tool's definition as it was stored for a model: its description, cut,
/// and its input schema, bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ToolDefinition {
    /// Its description.
    pub description: String,
    /// Its input schema.
    pub input_schema: serde_json::Value,
}

/// One resource, or resource template, of an MCP integration's catalog.
///
/// Listed with the tools, from `resources/list` and
/// `resources/templates/list`, and replaced whole with each listing: a URI
/// is read only when its server listed it, matches a listed template, or a
/// link from the same server reached the task. Its text is the server's
/// words, evidence and never instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationResource {
    /// Its integration.
    pub extension_id: ExtensionId,
    /// Its URI, or, for a template, its RFC 6570 form.
    pub uri: String,
    /// Whether it is a template rather than one resource.
    pub template: bool,
    /// The server's name for it.
    pub name: String,
    /// A title for a person, as the server gave it.
    pub title: Option<String>,
    /// The server's description, cut.
    pub description: Option<String>,
    /// Its media type, as the server gave it.
    pub media_type: Option<String>,
    /// The catalog version it was listed in.
    pub catalog_version: u64,
}

/// The longest resource URI or template recorded.
///
/// **Provisional**: 2 KiB, a URL's practical bound, so a listing a server pads
/// cannot fill the catalog, and a longer one is left out of it.
pub const MAX_RESOURCE_URI_BYTES: usize = 2_048;

/// One prompt of an MCP integration's catalog.
///
/// Offered to the person alone, never to a model: a prompt is user-invoked,
/// and what it returns is compiled as the server's words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationPrompt {
    /// Its integration.
    pub extension_id: ExtensionId,
    /// The server's name for it.
    pub name: String,
    /// A title for a person, as the server gave it.
    pub title: Option<String>,
    /// The server's description, cut.
    pub description: Option<String>,
    /// The arguments it takes, in the server's order.
    pub arguments: Vec<PromptArgument>,
    /// The catalog version it was listed in.
    pub catalog_version: u64,
}

/// One argument a prompt takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PromptArgument {
    /// Its name.
    pub name: String,
    /// The server's description of it, cut.
    pub description: Option<String>,
    /// Whether the prompt needs it.
    pub required: bool,
}

/// A person's invocation of an MCP prompt, as their message records it: the
/// integration, the prompt and the arguments they gave, their words. What the
/// server answered is not here; it is stored as an artifact and compiled as the
/// server's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationPromptInvocation {
    /// The integration.
    pub integration_id: ExtensionId,
    /// The prompt, by its name.
    pub prompt: String,
    /// Each argument's value, by its name; every value a string.
    pub arguments: std::collections::BTreeMap<String, String>,
}

/// The most arguments a prompt's invocation carries.
///
/// **Provisional**: sixteen. An invocation past it is refused, and a listed
/// prompt declaring more is left out of its integration's catalog.
pub const MAX_PROMPT_ARGUMENTS: usize = 16;

/// The most characters one argument's value carries.
///
/// **Provisional**: 4,000, as long as a question put to the person may be.
/// An invocation past it is refused.
pub const MAX_PROMPT_ARGUMENT_CHARS: usize = 4_000;

/// The most a resource's read may bring, its items' text and decoded bytes
/// together.
///
/// **Provisional**: the stdio transport's line bound, so a read over either
/// transport is held to what one message may carry; past it the read is refused
/// and nothing of it is kept.
pub const MAX_RESOURCE_READ_BYTES: usize = 4 * 1024 * 1024;

/// The most text a prompt's answer may hold, its messages rendered.
///
/// **Provisional**: a prompt is a page or a few of template, compiled whole at
/// P1 for its turn, so a server cannot fill a context with one; past it the
/// invocation is refused and nothing is recorded. Its media are stored as
/// artifacts and named, never compiled, so they are held to
/// [`MAX_RESOURCE_READ_BYTES`] with the text instead.
pub const MAX_PROMPT_ANSWER_BYTES: usize = 256 * 1024;

/// Whether `text` is a name a server's item can be recorded by: not empty,
/// no longer than [`MAX_RESOURCE_URI_BYTES`], with no control character.
fn recordable(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_RESOURCE_URI_BYTES && !text.chars().any(char::is_control)
}

impl IntegrationResource {
    /// Refuse a resource the catalog cannot hold: an empty, overlong or
    /// control-bearing URI or name, an empty media type, or a version
    /// before the first listing.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if !recordable(&self.uri) {
            return malformed(
                "integration_resource.uri",
                "1 to 2,048 bytes with no control character",
            );
        }
        if !recordable(&self.name) {
            return malformed(
                "integration_resource.name",
                "1 to 2,048 bytes with no control character",
            );
        }
        if self.media_type.as_deref().is_some_and(|m| !recordable(m)) {
            return malformed(
                "integration_resource.media_type",
                "1 to 2,048 bytes with no control character when given",
            );
        }
        if self.catalog_version == 0 {
            return malformed(
                "integration_resource.catalog_version",
                "listed in a catalog version, the first being 1",
            );
        }
        Ok(())
    }
}

impl IntegrationPrompt {
    /// Refuse a prompt the catalog cannot hold: an empty or control-bearing
    /// name, an argument with none or named twice, or a version before the
    /// first listing.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if !recordable(&self.name) {
            return malformed(
                "integration_prompt.name",
                "1 to 2,048 bytes with no control character",
            );
        }
        let mut names = std::collections::BTreeSet::new();
        for argument in &self.arguments {
            if !recordable(&argument.name) || !names.insert(argument.name.as_str()) {
                return malformed(
                    "integration_prompt.arguments",
                    "each argument is named, once, with no control character",
                );
            }
        }
        if self.catalog_version == 0 {
            return malformed(
                "integration_prompt.catalog_version",
                "listed in a catalog version, the first being 1",
            );
        }
        Ok(())
    }
}

impl IntegrationPromptInvocation {
    /// Refuse an invocation past its bounds: no prompt named, more than
    /// [`MAX_PROMPT_ARGUMENTS`] arguments, an argument with no name or a
    /// control character in it, or a value past
    /// [`MAX_PROMPT_ARGUMENT_CHARS`] characters.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if !recordable(&self.prompt) {
            return malformed(
                "integration_prompt.prompt",
                "1 to 2,048 bytes with no control character",
            );
        }
        if self.arguments.len() > MAX_PROMPT_ARGUMENTS {
            return malformed("integration_prompt.arguments", "at most sixteen arguments");
        }
        for (name, value) in &self.arguments {
            if !recordable(name) || value.chars().count() > MAX_PROMPT_ARGUMENT_CHARS {
                return malformed(
                    "integration_prompt.arguments",
                    "each argument named with no control character, its value at most 4,000 \
                     characters",
                );
            }
        }
        Ok(())
    }
}

/// A tool an agent selected for its task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationSelection {
    /// The agent.
    pub agent_id: AgentId,
    /// Its task.
    pub task_id: TaskId,
    /// The integration or executable skill offering the tool.
    pub extension_id: ExtensionId,
    /// The tool's local name.
    pub local_name: String,
    /// When it was selected.
    pub selected_at: Timestamp,
    /// When it was last selected or called.
    pub last_used_at: Timestamp,
}

/// A declarative skill an agent activated for its task, or one of its files
/// it loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SkillActivation {
    /// The agent.
    pub agent_id: AgentId,
    /// Its task.
    pub task_id: TaskId,
    /// The skill.
    pub extension_id: ExtensionId,
    /// The digest activated, compiled from that version.
    pub digest: ContentDigest,
    /// A file under `references/`, `templates/` or `examples/`, for a loaded
    /// reference; `None` for the skill itself.
    pub reference: Option<String>,
    /// When.
    pub activated_at: Timestamp,
}

/// The longest local tool name: the longest a provider accepts.
pub const MAX_LOCAL_NAME: usize = 64;

/// `part` as one segment of a local name: lowercased, every character
/// outside `[a-z0-9_]` written as `_`.
#[must_use]
pub fn name_segment(part: &str) -> String {
    part.chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// An MCP tool's local name, `mcp.<integration>.<tool>`, the end of one longer
/// than [`MAX_LOCAL_NAME`] cut and told apart by its last eight digits.
#[must_use]
pub fn mcp_tool_name(integration: &str, tool: &str) -> String {
    local_name("mcp", integration, tool)
}

/// An executable skill export's local name, `skill.<skill>.<export>`, the end of
/// one longer than [`MAX_LOCAL_NAME`] cut and told apart by its last eight digits.
#[must_use]
pub fn skill_tool_name(skill: &str, export: &str) -> String {
    local_name("skill", skill, export)
}

/// How much of `owner` a name that is cut keeps, so that enough of the tool's own
/// is left to be told by.
const OWNER_IN_A_CUT_NAME: usize = 24;

/// `<family>.<owner>.<tool>`, at most [`MAX_LOCAL_NAME`] characters: one that
/// would be longer keeps the beginnings of both and ends in eight digits made
/// from the whole of them, so that two that begin alike are two names, and each
/// is the same name at every listing.
fn local_name(family: &str, owner: &str, tool: &str) -> String {
    let (owned, named) = (name_segment(owner), name_segment(tool));
    let whole = format!("{family}.{owned}.{named}");
    if whole.len() <= MAX_LOCAL_NAME {
        return whole;
    }
    // FNV-1a. Nothing rests on nobody finding two that agree: two tools of one
    // name are both refused, and one server's is never another's.
    let digits = [owner, "\0", tool]
        .iter()
        .flat_map(|part| part.bytes())
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    let digits = (digits >> 32) ^ (digits & 0xffff_ffff);
    // Segments are ASCII, so any place is a character's edge.
    let owned = &owned[..owned.len().min(OWNER_IN_A_CUT_NAME)];
    let left = MAX_LOCAL_NAME - family.len() - owned.len() - 2 - 9;
    let named = &named[..named.len().min(left)];
    format!("{family}.{owned}.{named}_{digits:08x}")
}

/// Whether `name` is a declarative skill's name as the Agent Skills format
/// allows it: 1 to 64 lowercase letters, digits and hyphens, with no leading,
/// trailing or doubled hyphen.
#[must_use]
pub fn valid_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A tool is offered only at the definition a person accepted; one changed
    // since, listed since, or that cannot be judged is held back, and one last
    // listed before definitions were digested is not.
    #[test]
    fn a_tool_is_held_back_unless_its_definition_is_the_one_accepted() {
        let digest = |byte: u8| {
            Some(
                ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![byte; 32])
                    .unwrap(),
            )
        };
        let tool = |definition_digest, accepted_digest| IntegrationTool {
            extension_id: ExtensionId::generate(),
            remote_name: "list".into(),
            local_name: "mcp.github.list".into(),
            description: String::new(),
            input_schema: serde_json::json!({}),
            annotations: serde_json::Value::Null,
            classification: ToolClassification::Read,
            catalog_version: 1,
            available: true,
            definition_digest,
            accepted_digest,
            accepted: None,
        };
        assert!(!tool(digest(1), digest(1)).held_back());
        assert!(
            tool(digest(2), digest(1)).held_back(),
            "changed since accepted"
        );
        assert!(
            tool(digest(2), None).held_back(),
            "listed since, never accepted"
        );
        assert!(tool(None, digest(1)).held_back(), "cannot be judged");
        assert!(
            !tool(None, None).held_back(),
            "last listed before a later version"
        );
    }

    fn digest(byte: u8) -> ContentDigest {
        ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
    }

    fn extension(class: ExtensionClass, source: ExtensionSource) -> Extension {
        Extension {
            id: ExtensionId::generate(),
            identity: ExtensionIdentity {
                class,
                publisher: "user".into(),
                name: "github".into(),
                version: "0.0.0".into(),
                digest: digest(1),
            },
            source,
            location: "/home/p/.config/oath/integrations/github.toml".into(),
            workspace_id: (source == ExtensionSource::Project).then(WorkspaceId::generate),
            status: ExtensionStatus::Available,
            session_id: None,
            enabled_digest: None,
            installed_identity: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        }
    }

    // A project's code takes part only once a person enabled it at the digest
    // it has; a changed digest stops it; a system or user extension and a
    // project's declarative skill take part unless disabled.
    #[test]
    fn a_projects_code_takes_part_only_at_the_digest_a_person_enabled() {
        let mut project = extension(
            ExtensionClass::ExternalIntegration,
            ExtensionSource::Project,
        );
        assert!(!project.takes_part(), "found is not enabled");
        project.status = ExtensionStatus::Enabled;
        project.enabled_digest = Some(digest(1));
        assert!(project.takes_part());
        project.identity.digest = digest(2);
        assert!(!project.takes_part(), "a changed digest stops it");

        let skill = extension(ExtensionClass::DeclarativeSkill, ExtensionSource::Project);
        assert!(skill.takes_part(), "a trusted project's declarative skill");
        let mut user = extension(ExtensionClass::ExternalIntegration, ExtensionSource::User);
        assert!(user.takes_part());
        user.status = ExtensionStatus::Disabled;
        assert!(!user.takes_part());
    }

    #[test]
    fn an_extension_record_keeps_its_rules() {
        assert!(
            extension(ExtensionClass::ExternalIntegration, ExtensionSource::User)
                .validate()
                .is_ok()
        );
        let mut no_root = extension(ExtensionClass::DeclarativeSkill, ExtensionSource::Project);
        no_root.workspace_id = None;
        assert!(no_root.validate().is_err());
        let mut installed = extension(ExtensionClass::DeclarativeSkill, ExtensionSource::User);
        installed.installed_identity = Some(installed.identity.clone());
        assert!(
            installed.validate().is_err(),
            "only an executable skill is installed"
        );
        let plugin = extension(ExtensionClass::RuntimePlugin, ExtensionSource::User);
        assert!(plugin.validate().is_ok(), "a person's plugin is stored");
        assert!(
            extension(ExtensionClass::RuntimePlugin, ExtensionSource::Project)
                .validate()
                .is_err(),
            "a project's plugin is never read"
        );
        let mut enabled = plugin.clone();
        enabled.status = ExtensionStatus::Enabled;
        assert!(
            enabled.validate().is_err(),
            "an enabled plugin records the digest a person enabled"
        );
        let mut editor = extension(ExtensionClass::ExternalIntegration, ExtensionSource::Editor);
        assert!(editor.validate().is_err(), "an editor's names its session");
        editor.session_id = Some(SessionId::generate());
        assert!(editor.validate().is_ok());
        editor.identity.class = ExtensionClass::DeclarativeSkill;
        assert!(
            editor.validate().is_err(),
            "an editor passes MCP servers only"
        );
    }

    // A runtime plugin takes part only once a person enabled it at the digest
    // of the version installed, whatever its source, so a plugin in the
    // person's own directory does not run merely by being there, and one found
    // at a new version runs nothing new until it is installed and enabled
    // again.
    #[test]
    fn a_plugin_takes_part_only_once_enabled_at_the_version_installed() {
        let mut plugin = extension(ExtensionClass::RuntimePlugin, ExtensionSource::User);
        assert!(!plugin.takes_part(), "found, in the person's directory");
        plugin.installed_identity = Some(plugin.identity.clone());
        assert!(!plugin.takes_part(), "installed, not enabled");
        plugin.status = ExtensionStatus::Enabled;
        plugin.enabled_digest = Some(digest(1));
        assert!(plugin.takes_part());
        plugin.identity.digest = digest(2);
        assert!(
            plugin.takes_part(),
            "found at a new version, it runs the installed"
        );
        plugin.installed_identity.as_mut().unwrap().digest = digest(2);
        assert!(!plugin.takes_part(), "installed again, not enabled again");

        let mut editor = extension(ExtensionClass::ExternalIntegration, ExtensionSource::Editor);
        editor.session_id = Some(SessionId::generate());
        assert!(
            !editor.takes_part(),
            "an editor's server waits for a person"
        );
        editor.status = ExtensionStatus::Enabled;
        editor.enabled_digest = Some(digest(1));
        assert!(editor.takes_part());
    }

    // Local names are sanitized and bounded; a person's classification decides,
    // and an unclassified tool is write.
    #[test]
    fn local_names_are_sanitized_and_bounded_and_unclassified_tools_are_write() {
        assert_eq!(
            mcp_tool_name("GitHub-Pro", "search.issues"),
            "mcp.github_pro.search_issues"
        );
        // One too long for a provider keeps what it begins with and is told
        // from another by what it ends with, the same at every listing.
        let long = |tool: &str| {
            mcp_tool_name(
                "an-integration-of-a-very-long-name-indeed",
                &format!("create_a_pull_request_review_comment_reply_on_{tool}"),
            )
        };
        assert_eq!(
            long("a"),
            "mcp.an_integration_of_a_very.create_a_pull_request_revi_d4958c3b"
        );
        assert_ne!(long("a"), long("b"));
        assert!(long("a").len() == MAX_LOCAL_NAME && long("a").matches('.').count() == 2);
        assert_eq!(mcp_tool_name("a", &"t".repeat(80)).len(), MAX_LOCAL_NAME);
        assert_eq!(
            skill_tool_name("release-audit", "audit"),
            "skill.release_audit.audit"
        );
        let config = IntegrationConfig {
            transport: IntegrationTransport::Stdio,
            command: vec!["/usr/bin/server".into()],
            directory: None,
            url: None,
            credential: None,
            header: None,
            description: None,
            workspace: WorkspaceRequest::None,
            read: vec!["get_issue".into()],
            include: vec!["*".into()],
            exclude: vec!["delete_repo".into()],
            resources: true,
            prompts: true,
            data: None,
            declared: LaunchDeclaration::default(),
            pin: Vec::new(),
        };
        assert_eq!(config.classify("get_issue"), ToolClassification::Read);
        assert_eq!(config.classify("create_issue"), ToolClassification::Write);
        assert!(config.offers("create_issue"));
        assert!(!config.offers("delete_repo"));
    }

    // Any configuration's `data = "private"` taints what reads from it, and
    // only the system's or the person's lets a tainted task send to it unasked:
    // a project's marking never loosens a question, and an editor's server is
    // never marked; unmarked, nothing either way. A stored configuration with
    // no marking reads back with its own bytes.
    #[test]
    fn a_private_marking_taints_at_every_layer_and_exempts_only_the_persons_or_the_systems() {
        let private = Some(DataClass::Private);
        assert!(taints_on_read(private));
        assert!(!taints_on_read(None));
        for (source, keeps) in [
            (ExtensionSource::System, true),
            (ExtensionSource::User, true),
            (ExtensionSource::Project, false),
            (ExtensionSource::Editor, false),
        ] {
            assert_eq!(keeps_private(source, private), keeps, "{source:?}");
            assert!(!keeps_private(source, None), "{source:?} unmarked");
        }
        assert_eq!(serde_json::to_value(DataClass::Private).unwrap(), "PRIVATE");
        let older = serde_json::json!({
            "transport": "STDIO", "command": ["/usr/bin/server"], "directory": null,
            "url": null, "credential": null, "header": null, "description": null,
            "workspace": "NONE", "read": [], "include": ["*"], "exclude": []
        });
        let config: IntegrationConfig = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(config.data, None);
        assert_eq!(serde_json::to_value(&config).unwrap(), older);
    }

    // What the host stores from a private source's answer is classed
    // `SENSITIVE`, and from any other source `NORMAL`.
    #[test]
    fn what_is_stored_from_a_private_source_is_sensitive_and_from_any_other_normal() {
        use crate::sensitivity::Sensitivity;
        assert_eq!(
            stored_sensitivity(Some(DataClass::Private)),
            Sensitivity::Sensitive
        );
        assert_eq!(stored_sensitivity(None), Sensitivity::Normal);
    }

    // A local server's declaration is stored with its configuration, its
    // network as typed destinations and its env as variables naming bindings,
    // and absent when it declares nothing, so one stored before declarations
    // existed reads back with its own bytes, as the private marking's test
    // shows.
    #[test]
    fn a_declaration_is_stored_with_its_configuration_and_absent_when_empty() {
        let stored = serde_json::json!({
            "transport": "STDIO", "command": ["/usr/bin/server"], "directory": null,
            "url": null, "credential": null, "header": null, "description": null,
            "workspace": "NONE", "read": [], "include": ["*"], "exclude": [],
            "network": [{"kind": "HOST", "host": "api.github.com", "port": 443}],
            "env": {"GITHUB_TOKEN": "gh-token"}
        });
        let config: IntegrationConfig = serde_json::from_value(stored.clone()).unwrap();
        assert!(!config.declared.is_empty());
        assert_eq!(config.declared.network[0].to_string(), "api.github.com:443");
        assert_eq!(config.declared.env["GITHUB_TOKEN"], "gh-token");
        assert_eq!(serde_json::to_value(&config).unwrap(), stored);
        assert!(LaunchDeclaration::default().is_empty());
    }

    // The Agent Skills name rule.
    #[test]
    fn a_skill_name_follows_the_agent_skills_rule() {
        assert!(valid_skill_name("release-review"));
        for bad in ["", "Release", "-a", "a-", "a--b", "a_b", &"a".repeat(65)] {
            assert!(!valid_skill_name(bad), "{bad}");
        }
    }

    // A resource, a prompt and a person's invocation of one are held to the
    // catalog's and the invocation's bounds, and refused past them.
    #[test]
    fn a_resource_a_prompt_and_an_invocation_are_held_to_their_bounds() {
        let id = ExtensionId::generate();
        let resource = IntegrationResource {
            extension_id: id,
            uri: "file:///repo/README.md".into(),
            template: false,
            name: "README".into(),
            title: None,
            description: Some("the readme".into()),
            media_type: Some("text/markdown".into()),
            catalog_version: 1,
        };
        assert!(resource.validate().is_ok());
        for refused in [
            IntegrationResource {
                uri: String::new(),
                ..resource.clone()
            },
            IntegrationResource {
                uri: format!("file:///{}", "a".repeat(MAX_RESOURCE_URI_BYTES)),
                ..resource.clone()
            },
            IntegrationResource {
                name: "a\nb".into(),
                ..resource.clone()
            },
            IntegrationResource {
                media_type: Some(String::new()),
                ..resource.clone()
            },
            IntegrationResource {
                catalog_version: 0,
                ..resource.clone()
            },
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
        let argument = |name: &str| PromptArgument {
            name: name.into(),
            description: None,
            required: true,
        };
        let prompt = IntegrationPrompt {
            extension_id: id,
            name: "triage".into(),
            title: None,
            description: None,
            arguments: vec![argument("issue"), argument("label")],
            catalog_version: 2,
        };
        assert!(prompt.validate().is_ok());
        assert!(
            IntegrationPrompt {
                arguments: vec![argument("issue"), argument("issue")],
                ..prompt.clone()
            }
            .validate()
            .is_err()
        );
        let invocation = IntegrationPromptInvocation {
            integration_id: id,
            prompt: "triage".into(),
            arguments: [("issue".to_owned(), "x".repeat(MAX_PROMPT_ARGUMENT_CHARS))].into(),
        };
        assert!(invocation.validate().is_ok());
        let long = IntegrationPromptInvocation {
            arguments: [(
                "issue".to_owned(),
                "x".repeat(MAX_PROMPT_ARGUMENT_CHARS + 1),
            )]
            .into(),
            ..invocation.clone()
        };
        assert!(long.validate().is_err());
        let many = IntegrationPromptInvocation {
            arguments: (0..=MAX_PROMPT_ARGUMENTS)
                .map(|i| (format!("a{i}"), String::new()))
                .collect(),
            ..invocation.clone()
        };
        assert!(many.validate().is_err());
    }
}
