//! Capability-based authority.
//!
//! > Permissions describe authority. Capability grants instantiate authority.
//! > Sandboxes enforce authority. Approvals modify authority.
//!
//! `core` owns the *vocabulary* of authority. Evaluation and enforcement live in
//! `oath-execution`; nothing in this module decides anything. Authority is enforced
//! on two planes, and this module is neither of them.
//!
//! Instructions are not authority. No project file, skill, prompt, model output, MCP
//! resource, or agent message can produce a [`CapabilityGrant`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{
    AgentId, ApprovalRequestId, GrantId, OperationId, PolicyRuleId, PrincipalId, ProcessId,
    SessionId, TaskId, WorkspaceId,
};
use crate::time::Timestamp;

/// A capability namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum CapabilityNamespace {
    /// Reading and writing files.
    Filesystem,
    /// Spawning and signalling processes.
    Process,
    /// Outbound and inbound network access.
    Network,
    /// Using or revealing credential material.
    Secrets,
    /// Brokered external integrations.
    Integration,
    /// Reading, proposing, and curating memory.
    Memory,
    /// Spawning and controlling child agents.
    Agents,
    /// Workspace views and publishing.
    Workspace,
    /// Reading and exporting artifacts.
    Artifact,
    /// Paging a session's own history back. A new namespace to be decided.
    History,
    /// Host-level runtime control.
    Host,
    /// Physical device access.
    Device,
    /// Resource ceilings expressed as authority.
    Resource,
    /// The web, as a host asks others about it: searching it.
    Web,
    /// Pages in a browser: reading them and working them.
    Browser,
    /// How oath itself is set up.
    Settings,
}

impl CapabilityNamespace {
    /// The stable storage/wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Process => "process",
            Self::Network => "network",
            Self::Secrets => "secrets",
            Self::Integration => "integration",
            Self::Memory => "memory",
            Self::Agents => "agents",
            Self::Workspace => "workspace",
            Self::Artifact => "artifact",
            Self::History => "history",
            Self::Host => "host",
            Self::Device => "device",
            Self::Resource => "resource",
            Self::Web => "web",
            Self::Browser => "browser",
            Self::Settings => "settings",
        }
    }

    /// Every namespace.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Filesystem,
            Self::Process,
            Self::Network,
            Self::Secrets,
            Self::Integration,
            Self::Memory,
            Self::Agents,
            Self::Workspace,
            Self::Artifact,
            Self::History,
            Self::Host,
            Self::Device,
            Self::Resource,
            Self::Web,
            Self::Browser,
            Self::Settings,
        ]
    }
}

impl fmt::Display for CapabilityNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A typed operation class over a resource, such as `filesystem.read`.
///
/// The namespace is typed so that a capability can never be minted outside the
/// locked vocabulary; the action is free-form because capability granularity is
/// expected to evolve ("exact granularity may evolve").
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability {
    namespace: CapabilityNamespace,
    action: String,
}

impl Capability {
    /// Build a capability.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] when the action is empty, and
    /// [`DomainError::UnknownVariant`] when it is not a dot-separated lowercase
    /// identifier.
    pub fn new(
        namespace: CapabilityNamespace,
        action: impl Into<String>,
    ) -> Result<Self, DomainError> {
        let action = action.into();
        if action.is_empty() {
            return Err(DomainError::Empty {
                field: "capability.action",
            });
        }
        let valid = action.split('.').all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        });
        if !valid {
            return Err(DomainError::UnknownVariant {
                kind: "Capability",
                value: action,
            });
        }
        Ok(Self { namespace, action })
    }

    /// The namespace.
    #[must_use]
    pub const fn namespace(&self) -> CapabilityNamespace {
        self.namespace
    }

    /// The action within the namespace.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.namespace.label(), self.action)
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Capability({self})")
    }
}

impl FromStr for Capability {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ns, action) = s
            .split_once('.')
            .ok_or_else(|| DomainError::UnknownVariant {
                kind: "Capability",
                value: s.to_owned(),
            })?;
        let namespace = CapabilityNamespace::all()
            .iter()
            .copied()
            .find(|n| n.label() == ns)
            .ok_or_else(|| DomainError::UnknownVariant {
                kind: "CapabilityNamespace",
                value: ns.to_owned(),
            })?;
        Self::new(namespace, action)
    }
}

impl Serialize for Capability {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for Capability {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Capability")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A capability as `<namespace>.<action>`, e.g. `filesystem.read`.",
        })
    }
}

/// What a grant applies to.
///
/// Resource scopes are capability-specific typed matchers, not one universal
/// string pattern, and each shape arrives with the enforcement that reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum ResourceScope {
    /// Applies to nothing. The default for an unpopulated grant, so a partially
    /// constructed grant authorizes nothing rather than everything.
    #[default]
    Nothing,
    /// Applies to a specific workspace.
    Workspace {
        /// The workspace.
        workspace_id: WorkspaceId,
    },
    /// Applies to a specific task.
    Task {
        /// The task.
        task_id: TaskId,
    },
    /// Applies to one MCP integration, or one item of it: a tool, a resource
    /// or a prompt.
    ///
    /// Stored as the integration and, beside it, at most one of `tool`,
    /// `resource` or `prompt` naming the item, so a scope recorded before
    /// resources and prompts could be named, which named a tool as `tool` or
    /// nothing as `"tool": null`, reads back as the same scope. A stored
    /// scope naming two items is refused rather than read as either.
    Integration {
        /// The integration, by its extension's identity.
        integration_id: crate::ids::ExtensionId,
        /// One of its items; every item of it when absent.
        #[serde(flatten, with = "integration_item_keys")]
        #[cfg_attr(feature = "schemars", schemars(with = "IntegrationItemKeys"))]
        item: Option<IntegrationItem>,
    },
    /// The trace projection a runtime plugin may be given, at most at
    /// `visibility`.
    Trace {
        /// The plugin, by its extension's identity.
        plugin_id: crate::ids::ExtensionId,
        /// The most it may see.
        visibility: crate::plugin::ExportVisibility,
    },
    /// Where `network.connect` may reach, through the egress gateway
    /// (`crates.io:443`).
    Network {
        /// The destinations, at least one; a scope naming none covers
        /// nothing.
        destinations: Vec<crate::egress::NetworkDestination>,
    },
    /// One credential binding, for `secrets.use` or `secrets.reveal` held by
    /// a process. Names a `process:<name>` binding; which one is the authority,
    /// so it is named by identity.
    Credential {
        /// The binding.
        binding_id: crate::ids::CredentialBindingId,
    },
    /// One path in a workspace, and everything below it: what
    /// `workspace.protected_path_write` is asked for, naming the protected
    /// path a write reaches. A scope rather than a grant constraint, since a
    /// path narrows what a grant applies to, which is a scope's work, while a
    /// constraint narrows how much or how often.
    WorkspacePath {
        /// The workspace.
        workspace_id: WorkspaceId,
        /// The path, relative to the workspace's root, `/`-separated, with
        /// no empty, `.` or `..` component.
        path: String,
    },
    /// Whoever answers a search of the web, for `web.search`: a service the
    /// person named or a deployment, by the name each has in configuration.
    /// Each is asked about by itself, since each is given the words.
    Search {
        /// Its name: `tavily`, `deployment:sonnet`.
        by: String,
    },
}

/// One item of an MCP integration a scope may name: a tool, a resource or a
/// prompt, each by the server's own name for it. Closed: `TOOL`, `RESOURCE`,
/// `PROMPT`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", content = "name")]
pub enum IntegrationItem {
    /// A tool, by its remote name.
    Tool(String),
    /// A resource, by its URI as its server listed it.
    Resource(String),
    /// A prompt, by its name.
    Prompt(String),
}

impl IntegrationItem {
    /// The server's name for it.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Tool(name) | Self::Resource(name) | Self::Prompt(name) => name,
        }
    }
}

/// How an [`IntegrationItem`] is stored beside its integration in a scope:
/// at most one of three keys, of which a scope recorded before resources and
/// prompts could be named carries only `tool`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationItemKeys {
    /// A tool, by its remote name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// A resource, by its URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// A prompt, by its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

/// The serde form of [`ResourceScope::Integration`]'s item, flattened into
/// the scope as [`IntegrationItemKeys`].
mod integration_item_keys {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{IntegrationItem, IntegrationItemKeys};

    // `serialize_with` hands the field by reference, so the signature is
    // serde's and not clippy's.
    #[allow(clippy::ref_option)]
    pub(super) fn serialize<S: Serializer>(
        item: &Option<IntegrationItem>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut keys = IntegrationItemKeys::default();
        match item {
            None => {}
            Some(IntegrationItem::Tool(name)) => keys.tool = Some(name.clone()),
            Some(IntegrationItem::Resource(uri)) => keys.resource = Some(uri.clone()),
            Some(IntegrationItem::Prompt(name)) => keys.prompt = Some(name.clone()),
        }
        keys.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<IntegrationItem>, D::Error> {
        let keys = IntegrationItemKeys::deserialize(deserializer)?;
        match (keys.tool, keys.resource, keys.prompt) {
            (None, None, None) => Ok(None),
            (Some(tool), None, None) => Ok(Some(IntegrationItem::Tool(tool))),
            (None, Some(uri), None) => Ok(Some(IntegrationItem::Resource(uri))),
            (None, None, Some(prompt)) => Ok(Some(IntegrationItem::Prompt(prompt))),
            // Two items in one scope name neither: refused, never read as
            // the integration whole, which would widen it.
            _ => Err(serde::de::Error::custom(
                "an integration scope names at most one of a tool, a resource or a prompt",
            )),
        }
    }
}

impl ResourceScope {
    /// The scope of the whole of an integration, every item of it.
    #[must_use]
    pub const fn integration(integration_id: crate::ids::ExtensionId) -> Self {
        Self::Integration {
            integration_id,
            item: None,
        }
    }

    /// The scope of one item of an integration.
    #[must_use]
    pub const fn integration_item(
        integration_id: crate::ids::ExtensionId,
        item: IntegrationItem,
    ) -> Self {
        Self::Integration {
            integration_id,
            item: Some(item),
        }
    }

    /// A scope over `path` in `workspace_id`, if `path` is a relative,
    /// `/`-separated path with no empty, `.` or `..` component and no NUL:
    /// the form a protected path is named in.
    #[must_use]
    pub fn workspace_path(workspace_id: WorkspaceId, path: &str) -> Option<Self> {
        let well_formed = !path.is_empty()
            && !path.starts_with('/')
            && !path.contains('\0')
            && path.split('/').all(|c| !matches!(c, "" | "." | ".."));
        well_formed.then(|| Self::WorkspacePath {
            workspace_id,
            path: path.to_owned(),
        })
    }

    /// The public suffix a destination of this scope is a wildcard on, if
    /// one is: a `Network` scope naming `*.github.io:443`, which no
    /// destination parsed now can, and one stored before such wildcards were
    /// refused may. Such a scope is judged unreadable as a whole: it covers
    /// nothing and nothing covers it, a request naming one is refused before
    /// policy, and doctor names a grant or a rule that holds one
    /// (`grant_public_suffix`).
    #[must_use]
    pub fn public_suffix_wildcard(&self) -> Option<&crate::egress::HostName> {
        match self {
            Self::Network { destinations } => destinations
                .iter()
                .find_map(crate::egress::NetworkDestination::public_suffix_wildcard),
            _ => None,
        }
    }

    /// Whether a grant or rule scoped to `self` covers a request for
    /// `requested`.
    ///
    /// A task covers itself only; a workspace covers itself and every path in
    /// it. An integration covers itself and each of its items; an item covers
    /// itself only, so a person's standing answer for a server waives the
    /// question for every item of it, and one for an item for that item alone.
    /// [`ResourceScope::Nothing`] covers nothing and is covered by nothing.
    #[must_use]
    pub fn contains(&self, requested: &Self) -> bool {
        match (self, requested) {
            (Self::Nothing, _) | (_, Self::Nothing) => false,
            (
                Self::Workspace {
                    workspace_id: granted,
                },
                Self::Workspace {
                    workspace_id: asked,
                },
            ) => granted == asked,
            (Self::Task { task_id: granted }, Self::Task { task_id: asked }) => granted == asked,
            // A plugin's trace at a visibility covers its trace at that
            // visibility or less, never another plugin's.
            (
                Self::Trace {
                    plugin_id: granted,
                    visibility: most,
                },
                Self::Trace {
                    plugin_id: asked,
                    visibility: wanted,
                },
            ) => granted == asked && wanted <= most,
            // An integration covers each of its items, and an item itself
            // alone: a tool never covers a resource or a prompt of the same
            // name.
            (
                Self::Integration {
                    integration_id: granted,
                    item: granted_item,
                },
                Self::Integration {
                    integration_id: asked,
                    item: asked_item,
                },
            ) => {
                granted == asked
                    && match granted_item {
                        None => true,
                        Some(item) => asked_item.as_ref() == Some(item),
                    }
            }
            // Every destination asked for is covered by one granted, on its
            // own port. A request naming none asks for nothing a grant could
            // cover. A scope naming a wildcard on a public suffix, stored
            // before the parser refused one, is unreadable as a whole, so the
            // other destinations it names are not honoured either.
            (
                Self::Network {
                    destinations: granted,
                },
                Self::Network {
                    destinations: asked,
                },
            ) => {
                !asked.is_empty()
                    && self.public_suffix_wildcard().is_none()
                    && asked
                        .iter()
                        .all(|asked| granted.iter().any(|granted| granted.covers(asked)))
            }
            (
                Self::Credential {
                    binding_id: granted,
                },
                Self::Credential { binding_id: asked },
            ) => granted == asked,
            // A workspace covers every path in it, so a rule scoped to a
            // root speaks for its paths; a path covers itself and every path
            // below it, component by component, so `a` covers `a/b` and
            // never `ab`. A path never covers its workspace.
            (
                Self::Workspace {
                    workspace_id: granted,
                },
                Self::WorkspacePath {
                    workspace_id: asked,
                    ..
                },
            ) => granted == asked,
            (
                Self::WorkspacePath {
                    workspace_id: granted,
                    path: granted_path,
                },
                Self::WorkspacePath {
                    workspace_id: asked,
                    path: asked_path,
                },
            ) => {
                granted == asked
                    && (asked_path == granted_path
                        || asked_path
                            .strip_prefix(granted_path.as_str())
                            .is_some_and(|rest| rest.starts_with('/')))
            }
            (Self::Search { by: granted }, Self::Search { by: asked }) => granted == asked,
            _ => false,
        }
    }
}

/// What a credential binding for the service `service`, which searches the
/// web, records as what it is for, so that nothing else, whose names hold no
/// colon, can be handed it.
#[must_use]
pub fn search_binding_target(service: &str) -> String {
    format!("search:{service}")
}

/// How long a grant remains usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum GrantLifetime {
    /// Valid for exactly one use.
    OneUse,
    /// Valid for one operation.
    Operation,
    /// Valid for one turn.
    Turn,
    /// Valid for the task's lifetime.
    Task,
    /// Valid for the session's lifetime.
    Session,
    /// Valid until an expiry instant.
    TimeLease,
    /// Minted from a standing policy rule. Still a finite runtime grant, never
    /// an immortal authority object.
    PersistentPolicyDerived,
}

/// Whether and how far a grant may be passed to children.
///
/// Possessing a capability does not automatically permit delegating it. The
/// default is therefore non-delegable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DelegationPolicy {
    /// Whether the grant may be delegated at all.
    pub allowed: bool,
    /// How many levels of delegation are permitted.
    pub max_depth: u32,
}

impl DelegationPolicy {
    /// Delegable one level down, and no further: what a session's root grants
    /// for the read capabilities carry.
    #[must_use]
    pub const fn one_level() -> Self {
        Self {
            allowed: true,
            max_depth: 1,
        }
    }
}

/// The issuer every host-configured grant names.
///
/// No `PolicyRule` is stored behind it: host grants come from the host's
/// configuration, not from a policy rule, and this one fixed identity is how a
/// stored grant says it came from there, so that bringing a session's grants
/// into line with the configuration touches those and never one an approval
/// issued. Every grant names an issuer, and this is theirs.
pub const HOST_CONFIGURATION_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_686f_7374_0001,
));

/// The identity of the one rule the host holds without storing it: every
/// publish of a change set is asked about.
///
/// At the profile layer, weaker than user and project policy, so a person's
/// standing answer, stored at the user layer, satisfies it, and a policy
/// file's `DENY` still denies; a plain `ALLOW` does not waive it, as for any
/// rule that asks. Trusted, scoped to every workspace, with no provenance, as
/// [`HOST_CONFIGURATION_RULE`] has no stored rule behind it.
pub const BUILT_IN_PUBLISH_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7075_626c_0001,
));

/// The host's built-in rule that every MCP tool call is asked about:
/// `REQUIRE_APPROVAL` for `integration.mcp.read` and `integration.mcp.write` at
/// the profile layer, as [`BUILT_IN_PUBLISH_RULE`] is for publishing, so a
/// person's standing answer for a server or a tool waives it and a policy
/// file's `DENY` still denies.
pub const BUILT_IN_INTEGRATION_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_6d63_7000_0001,
));

/// The host's built-in rule that every delegation to a remote agent is asked
/// about: `REQUIRE_APPROVAL` for `integration.a2a.delegate` at the profile
/// layer, as [`BUILT_IN_INTEGRATION_RULE`] is for an MCP tool's call, so a
/// person's standing answer for a remote agent waives it and a policy file's
/// `DENY` still denies.
pub const BUILT_IN_REMOTE_DELEGATION_RULE: PolicyRuleId = PolicyRuleId::from_uuid(
    uuid::Uuid::from_u128(0x6f61_7468_0000_4000_8000_6132_6100_0001),
);

/// The host's built-in rule that every delegation to an agent program is asked
/// about: `REQUIRE_APPROVAL` for `integration.program.delegate` at the profile
/// layer, as [`BUILT_IN_REMOTE_DELEGATION_RULE`] is for a remote agent, so a
/// person's standing answer for a program waives it and a policy file's `DENY`
/// still denies.
pub const BUILT_IN_PROGRAM_DELEGATION_RULE: PolicyRuleId = PolicyRuleId::from_uuid(
    uuid::Uuid::from_u128(0x6f61_7468_0000_4000_8000_7072_6700_0001),
);

/// The host's built-in rule that an agent program searching the web itself is
/// asked about: `REQUIRE_APPROVAL` for `integration.program.search` at the
/// profile layer, as [`BUILT_IN_PROGRAM_DELEGATION_RULE`] is for giving it a
/// task. The program's own search goes by its vendor's servers and past the
/// host's gateway, and asks nobody, so what is asked about is whether it may
/// search at all. A person's standing answer for a program waives it and a
/// policy file's `DENY` still denies.
pub const BUILT_IN_PROGRAM_SEARCH_RULE: PolicyRuleId = PolicyRuleId::from_uuid(
    uuid::Uuid::from_u128(0x6f61_7468_0000_4000_8000_7072_6700_0002),
);

/// The host's built-in rule that an agent's search of the web is asked about:
/// `REQUIRE_APPROVAL` for `web.search` at the profile layer, as
/// [`BUILT_IN_PROGRAM_SEARCH_RULE`] is for a program's own, since its words go
/// to whoever answers it. A person's standing answer for one that answers
/// waives it and a policy file's `DENY` still denies.
pub const BUILT_IN_WEB_SEARCH_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7765_6200_0001,
));

/// The host's built-in issuance of `secrets.use` to a remote integration's
/// `IntegrationSession`, for the credential binding its configuration names:
/// what a grant the gateway holds names as its issuer. Not a rule the broker
/// evaluates: `secrets.use` is never an agent's, so no request reaches one.
pub const BUILT_IN_CREDENTIAL_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7365_6300_0001,
));

/// The host's built-in rule that every write to a path a policy file
/// classifies as protected is asked about: `REQUIRE_APPROVAL` for
/// `workspace.protected_path_write` at the profile layer, as
/// [`BUILT_IN_PUBLISH_RULE`] is for publishing, so a person's standing answer
/// for the path waives it and a policy file's `DENY` still denies.
pub const BUILT_IN_PROTECTED_PATH_RULE: PolicyRuleId = PolicyRuleId::from_uuid(
    uuid::Uuid::from_u128(0x6f61_7468_0000_4000_8000_7072_6f74_0001),
);

/// The host's built-in rule that every read of a secret path is asked about:
/// `REQUIRE_APPROVAL` for `workspace.secret_path_read` at the profile layer, as
/// [`BUILT_IN_PROTECTED_PATH_RULE`] is for a protected path's write, so a
/// person's standing answer for the path waives it and a policy file's `DENY`
/// still denies. The file tools ask it before reading a secret path, and a
/// process asks it among its own grants.
pub const BUILT_IN_SECRET_PATH_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7370_6174_0001,
));

/// The host's built-in rule that a process's own `network.connect`,
/// `network.lan` and `secrets.use` are asked about: `REQUIRE_APPROVAL` at the profile layer, as
/// [`BUILT_IN_PUBLISH_RULE`] is for publishing, so a person's standing answer
/// for a destination or a binding waives it and a policy file's `DENY` still
/// denies.
pub const BUILT_IN_PROCESS_ELEVATION_RULE: PolicyRuleId = PolicyRuleId::from_uuid(
    uuid::Uuid::from_u128(0x6f61_7468_0000_4000_8000_7072_6f63_0001),
);

/// The host's built-in rule that every `secrets.reveal` is asked about, of
/// the person, for each process, and never waived by a standing rule:
/// `REQUIRE_APPROVAL` at the compiled-safety layer, the strongest, so no
/// approved `ALLOW`, which a person's standing answer records at the user
/// layer, answers it, and a policy file's `DENY` still denies. The broker also
/// lets only an answer given once for the operation answer it, so a task's or a
/// session's answer does not either.
pub const BUILT_IN_REVEAL_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7265_7600_0001,
));

/// The host's built-in rule that a browser signed in as its person at a site
/// is asked about, and each change its pages would send there, and that a
/// machine's own certificate, which nobody else vouches for, is trusted:
/// `REQUIRE_APPROVAL` for `browser.signed_in`, `browser.send` and `browser.trust` at the profile
/// layer, as [`BUILT_IN_PUBLISH_RULE`] is for publishing, so a policy file's
/// `DENY` still denies. Answered once, for the task or for the session, and
/// never from now on ([`answer_offered_for`]): what is read there goes to the
/// agent's model, and what is sent is sent as them.
pub const BUILT_IN_SIGNED_IN_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7369_6700_0001,
));

/// The host's built-in rule that a change a page would send while a password or
/// a payment card's number is filled in on it is asked about each time:
/// `REQUIRE_APPROVAL` for `browser.send_secret` at the compiled-safety layer, as
/// [`BUILT_IN_REVEAL_RULE`] is for a secret's value, and answered as that is.
pub const BUILT_IN_SEND_SECRET_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7369_6700_0002,
));

/// The host's built-in rule that a task tainted by private data asks its
/// person before every open-world send: an `integration.mcp.write` to an
/// integration its system's or person's configuration does not mark private, an
/// `integration.a2a.delegate` to a remote agent not marked private, the
/// delegation and an answer to its task alike, an
/// `integration.program.delegate` to an agent program not marked private,
/// which sends what it reads to its vendor, an `integration.program.search` by
/// one, whose words go further still, a `web.search`, whose words go to whoever
/// answers it, a process's own `network.connect` and `network.lan`, and a
/// browser signed in at any site but the one the data is of.
///
/// Held at the profile layer, as [`BUILT_IN_INTEGRATION_RULE`] is, and not
/// a stored rule: the broker evaluates it where the request's task is
/// tainted and the request is one of those sends, turning every verdict but
/// a `DENY` into this question. A person's standing answer and a policy
/// file's `ALLOW` do not waive it, and a `DENY` still denies; only an
/// answer given to a question this rule asked, once for its operation or
/// for its task, answers it.
pub const BUILT_IN_TAINT_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_7461_696e_0001,
));

/// The host's built-in rule that an agent's publish of a change set whose
/// latest verdict is a pass without evidence is asked of its person: a pass the
/// host bound to no command its verifier ran
/// ([`crate::workspace::ChangeSetVerification::is_evidenced`]).
///
/// Held at the profile layer, as [`BUILT_IN_PUBLISH_RULE`] is, and not a
/// stored rule: the broker evaluates it where a `workspace.publish` request
/// names such a change set as an agent's to publish, turning every verdict
/// but a `DENY` into this question, as [`BUILT_IN_TAINT_RULE`] does. A
/// person's standing answer, a task's or a session's answer to an earlier
/// question and a policy file's `ALLOW` do not waive it, and a `DENY` still
/// denies; only an answer to a question asked for the publish's own
/// operation answers it, whatever its scope, which applies afterwards only
/// to a pass with evidence. A person's own publish from a client is their
/// act and answers it.
pub const BUILT_IN_EVIDENCE_RULE: PolicyRuleId = PolicyRuleId::from_uuid(uuid::Uuid::from_u128(
    0x6f61_7468_0000_4000_8000_6576_6964_0001,
));

/// The capabilities a process holds of its own and no agent does: what an
/// `exec`'s or a `process.start`'s `grants` and `env_refs` ask for, and what a
/// browser signed in as its person does there, held by the
/// [`GrantSubject::Process`] subject for one operation.
pub const PROCESS_ONLY_CAPABILITIES: &[&str] = &[
    "network.connect",
    "network.lan",
    "secrets.use",
    "secrets.reveal",
    "browser.signed_in",
    "browser.send",
    "browser.send_secret",
    "browser.trust",
];

/// Whether `capability` is one only a process holds
/// ([`PROCESS_ONLY_CAPABILITIES`]).
#[must_use]
pub fn is_process_only(capability: &Capability) -> bool {
    PROCESS_ONLY_CAPABILITIES.contains(&capability.to_string().as_str())
}

/// Whether only an answer given once, for the operation that asks, answers
/// `capability`: `secrets.reveal`, and `browser.send_secret`, a change sent while
/// a password or a payment card's number is filled in.
#[must_use]
pub fn is_answered_each_time(capability: &Capability) -> bool {
    matches!(
        capability.to_string().as_str(),
        "secrets.reveal" | "browser.send_secret"
    )
}

/// Whether an answer to `capability` stands for a session at most: what a
/// browser signed in as its person does there, what one that is not sends once
/// something was done on its page, and whose certificate it trusts.
fn stands_for_a_session_at_most(capability: &Capability) -> bool {
    matches!(
        capability.to_string().as_str(),
        "browser.signed_in" | "browser.send" | "browser.trust"
    )
}

/// Whether a question asking for `capability` may be answered
/// `resolution`: every answer, but for `secrets.reveal` and
/// `browser.send_secret`, which are answered once, for the process that asked,
/// or denied, and never for a task, a session or from now on
/// ([`is_answered_each_time`]); and for a browser signed in as its person and
/// what it sends there, never from now on. The one rule the approval desk refuses an answer by
/// and a client offers its person answers by, so no client offers an answer the
/// host would refuse.
#[must_use]
pub fn answer_offered(capability: &Capability, resolution: ApprovalResolution) -> bool {
    answer_offered_for(capability, None, resolution)
}

/// As [`answer_offered`], for a question asked for `taint`: one the
/// built-in taint rule asked ([`BUILT_IN_TAINT_RULE`]) is answered once,
/// for its task, or denied, and never for a session or from now on, since
/// an answer that outlives its task would waive the question in a task its
/// person never saw tainted. The one rule the approval desk refuses an answer
/// by and a client offers its person answers by.
#[must_use]
pub fn answer_offered_for(
    capability: &Capability,
    taint: Option<crate::task::TaintKind>,
    resolution: ApprovalResolution,
) -> bool {
    let each_time = !is_answered_each_time(capability)
        || matches!(
            resolution,
            ApprovalResolution::AllowedOnce | ApprovalResolution::Denied
        );
    let lasts = !stands_for_a_session_at_most(capability)
        || resolution != ApprovalResolution::AllowedPolicy;
    let tainted = taint.is_none()
        || matches!(
            resolution,
            ApprovalResolution::AllowedOnce
                | ApprovalResolution::AllowedTask
                | ApprovalResolution::Denied
        );
    each_time && lasts && tainted
}

/// The rules the host evaluates for `capability` without storing them:
/// [`BUILT_IN_PUBLISH_RULE`] for `workspace.publish`,
/// [`BUILT_IN_INTEGRATION_RULE`] for the two MCP capabilities,
/// [`BUILT_IN_REMOTE_DELEGATION_RULE`] for `integration.a2a.delegate`,
/// [`BUILT_IN_PROGRAM_DELEGATION_RULE`] for `integration.program.delegate`,
/// [`BUILT_IN_PROGRAM_SEARCH_RULE`] for `integration.program.search`,
/// [`BUILT_IN_WEB_SEARCH_RULE`] for `web.search`,
/// [`BUILT_IN_PROTECTED_PATH_RULE`] for `workspace.protected_path_write`,
/// [`BUILT_IN_SECRET_PATH_RULE`] for `workspace.secret_path_read`,
/// [`BUILT_IN_PROCESS_ELEVATION_RULE`] for `network.connect`, `network.lan`
/// and `secrets.use`, [`BUILT_IN_REVEAL_RULE`] for `secrets.reveal`,
/// [`BUILT_IN_SIGNED_IN_RULE`] for `browser.signed_in`, `browser.send` and
/// `browser.trust`,
/// [`BUILT_IN_SEND_SECRET_RULE`] for `browser.send_secret`, and nothing else.
#[must_use]
pub fn built_in_rules(capability: &Capability) -> Vec<PolicyRule> {
    let (id, source) = match capability.to_string().as_str() {
        "workspace.publish" => (BUILT_IN_PUBLISH_RULE, PolicyLayer::Profile),
        "workspace.protected_path_write" => (BUILT_IN_PROTECTED_PATH_RULE, PolicyLayer::Profile),
        "workspace.secret_path_read" => (BUILT_IN_SECRET_PATH_RULE, PolicyLayer::Profile),
        "integration.mcp.read" | "integration.mcp.write" => {
            (BUILT_IN_INTEGRATION_RULE, PolicyLayer::Profile)
        }
        "integration.a2a.delegate" => (BUILT_IN_REMOTE_DELEGATION_RULE, PolicyLayer::Profile),
        "integration.program.delegate" => (BUILT_IN_PROGRAM_DELEGATION_RULE, PolicyLayer::Profile),
        "integration.program.search" => (BUILT_IN_PROGRAM_SEARCH_RULE, PolicyLayer::Profile),
        "web.search" => (BUILT_IN_WEB_SEARCH_RULE, PolicyLayer::Profile),
        "network.connect" | "network.lan" | "secrets.use" => {
            (BUILT_IN_PROCESS_ELEVATION_RULE, PolicyLayer::Profile)
        }
        "secrets.reveal" => (BUILT_IN_REVEAL_RULE, PolicyLayer::CompiledSafety),
        "browser.signed_in" | "browser.send" | "browser.trust" => {
            (BUILT_IN_SIGNED_IN_RULE, PolicyLayer::Profile)
        }
        "browser.send_secret" => (BUILT_IN_SEND_SECRET_RULE, PolicyLayer::CompiledSafety),
        _ => return Vec::new(),
    };
    vec![PolicyRule {
        id,
        scope: PolicyScope::Global,
        effect: PolicyEffect::RequireApproval,
        matcher: PolicyMatcher::Capability {
            capability: capability.clone(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: crate::time::Timestamp::UNIX_EPOCH,
        revoked_at: None,
    }]
}

impl Default for DelegationPolicy {
    /// Non-delegable.
    fn default() -> Self {
        Self {
            allowed: false,
            max_depth: 0,
        }
    }
}

/// What a grant is issued.
///
/// A capability granted to an agent is not automatically granted to every
/// plugin or integration it can invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", content = "id")]
#[non_exhaustive]
pub enum GrantSubject {
    /// One reasoning worker.
    Agent(AgentId),
    /// One supervised process.
    Process(ProcessId),
    /// One invocation of an executable skill, named by its operation.
    SkillInvocation(OperationId),
    /// One MCP integration within one session: what a local server's
    /// sandbox is derived from, and what a remote one's credential is used
    /// for.
    IntegrationSession {
        /// The integration.
        integration_id: crate::ids::ExtensionId,
        /// The session.
        session_id: crate::ids::SessionId,
    },
    /// One run of a runtime plugin.
    PluginInstance(crate::ids::PluginInstanceId),
    /// One task given to an agent program: what the program has this host do
    /// for it is done under what this task holds, never under what the agent
    /// that delegated it does, nor the other way.
    ProgramTask(crate::ids::ProgramTaskId),
}

/// Who issued a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum GrantIssuer {
    /// Compiled-in or administrator policy.
    Policy {
        /// The rule that authorized issuance.
        rule_id: PolicyRuleId,
    },
    /// A user approval decision.
    Approval {
        /// The approval that authorized issuance.
        approval_id: ApprovalRequestId,
    },
    /// Attenuated delegation from a parent grant.
    Delegation {
        /// The parent grant.
        parent_grant_id: GrantId,
    },
}

/// Whether a grant may currently be exercised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GrantStatus {
    /// Usable, subject to policy at use time.
    Active,
    /// Past its lifetime.
    Expired,
    /// Withdrawn.
    Revoked,
    /// A one-use grant that has been spent.
    Consumed,
    /// Failed revalidation after restart.
    Invalid,
}

/// Bounds on how much a grant may be exercised.
///
/// Several of the constraints a grant can carry are already expressed
/// elsewhere on the grant and are deliberately not duplicated here: *specific
/// path*, *specific workspace*, *specific task*, *specific command*, *specific
/// network host*, and *specific integration method* are all [`ResourceScope`],
/// and *time expiry* is [`CapabilityGrant::expires_at`]. What remains are the
/// quantitative bounds, which have nowhere else to live.
///
/// Every field is `None`/`false` by default, and an absent bound means
/// unbounded *at this level*: it never widens a parent's bound, because
/// [`GrantConstraints::intersect`] keeps the tighter of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GrantConstraints {
    /// Total bytes this grant may read or write.
    pub max_bytes: Option<u64>,
    /// How many times the capability may be exercised.
    pub max_operations: Option<u64>,
    /// Whether the grant permits observation only.
    pub read_only: bool,
    /// How many exercises are permitted per minute.
    pub rate_limit_per_minute: Option<u32>,
}

impl GrantConstraints {
    /// The restrictive intersection of two constraint sets.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        fn tighter(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            }
        }
        Self {
            max_bytes: tighter(self.max_bytes, other.max_bytes),
            max_operations: tighter(self.max_operations, other.max_operations),
            // Read-only is a restriction, so either side asserting it wins.
            read_only: self.read_only || other.read_only,
            rate_limit_per_minute: tighter(
                self.rate_limit_per_minute.map(u64::from),
                other.rate_limit_per_minute.map(u64::from),
            )
            .and_then(|v| u32::try_from(v).ok()),
        }
    }
}

/// Concrete runtime authority.
///
/// Persisted grants are not trusted merely because they existed before a crash;
/// they are revalidated against current policy at startup and at use time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrant {
    /// Stable identity.
    pub id: GrantId,
    /// Whose authority this instantiates.
    pub principal_id: PrincipalId,
    /// Who may exercise it.
    pub subject: GrantSubject,
    /// What operation class it authorizes.
    pub capability: Capability,
    /// What it applies to.
    pub resource_scope: ResourceScope,
    /// How much it may be exercised.
    pub constraints: GrantConstraints,
    /// Who issued it.
    pub issued_by: GrantIssuer,
    /// Why it was issued. Audit only; never consulted for authorization.
    ///
    /// Required, not optional. The design lists a reason among what a grant
    /// includes, unqualified and beside the issuer. The minting authority knows
    /// why it is minting; making the field optional would let that be dropped
    /// at the one moment it is free to record, and leave an audit with a grant
    /// that says nothing for itself.
    pub reason: String,
    /// The grant it was attenuated from, if any.
    pub parent_grant_id: Option<GrantId>,
    /// How long it lasts.
    pub lifetime: GrantLifetime,
    /// Whether it may be passed on.
    pub delegation_policy: DelegationPolicy,
    /// When it was issued.
    pub created_at: Timestamp,
    /// When it expires, for time-leased grants.
    pub expires_at: Option<Timestamp>,
    /// When a one-use grant was spent.
    pub consumed_at: Option<Timestamp>,
    /// The operation a one-use grant may be spent by, if one holds it: an
    /// answer given once is held for the call its question was raised for,
    /// spent when that call is dispatched and `INVALID` once it is settled
    /// unsent. One held for none is held by the first request that uses it. On
    /// a process's own `OPERATION` grant, the operation it was minted for,
    /// which the grant sweep finds it by and which never spends it. Absent on
    /// every other lifetime, and on a grant stored before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_for_operation_id: Option<OperationId>,
    /// Lifecycle state.
    pub status: GrantStatus,
}

/// What the grant sweep found of the record a grant's lifetime binds it to.
///
/// Found by the host, since no grant names a task, an operation or a
/// session: a task through the approval that minted the grant or its holder
/// agent's task, an operation through a skill invocation's subject, a
/// session through its holder. A one-use grant held for an operation is
/// bound to that operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantBound {
    /// It is still under way.
    Live,
    /// It has ended: a task in a terminal status, an operation with an
    /// outcome, a session closed.
    Ended,
    /// None could be found. The check at use refuses such a grant as
    /// unenforceable; the sweep leaves it, since it invents no ending.
    Unbound,
}

/// What the grant sweep does to a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantSweep {
    /// Its time has passed: `EXPIRED`.
    Expire,
    /// Its bound has ended, or its parent has: `INVALID`, for this reason.
    Invalidate(&'static str),
}

/// How the grant sweep judges one grant. `None` leaves it as it is.
///
/// Only an `ACTIVE` grant moves; one already `REVOKED`, `CONSUMED`,
/// `EXPIRED` or `INVALID` is left. A grant past its time is `EXPIRED` before
/// anything else is asked of it. Then one whose parent is `REVOKED`,
/// `EXPIRED` or `INVALID` is `INVALID`, as the check at use already treats it;
/// a spent one-use grant is never a parent, since none may be delegated from. A
/// turn's grant names no turn and is `INVALID` on sight. A task's, a session's
/// and an operation's are `INVALID` once their bound has ended. A one-use grant
/// held for an operation is `INVALID` once that operation is settled, which
/// every ending commits with it and this repeats for one a host's death cut
/// short; an approval's held for none, which recovery released or no operation
/// asked for, once its task has ended. A task interrupted by its host's death
/// has not ended, so its grants, and an answer recovery released, stay for the
/// turn that resumes it. A time lease and a grant derived from a standing rule
/// end only by their time, except a plugin run's, which ends when its run
/// stops.
#[must_use]
pub fn sweep_grant(
    grant: &CapabilityGrant,
    now: Timestamp,
    parent: Option<GrantStatus>,
    bound: GrantBound,
) -> Option<GrantSweep> {
    if grant.status != GrantStatus::Active {
        return None;
    }
    if grant.expires_at.is_some_and(|at| at <= now) {
        return Some(GrantSweep::Expire);
    }
    if matches!(
        parent,
        Some(GrantStatus::Revoked | GrantStatus::Expired | GrantStatus::Invalid)
    ) {
        return Some(GrantSweep::Invalidate(
            "its parent grant is no longer active",
        ));
    }
    let ended = bound == GrantBound::Ended;
    match grant.lifetime {
        GrantLifetime::Turn => Some(GrantSweep::Invalidate(
            "a turn's grant names no turn to be bounded by",
        )),
        GrantLifetime::Task if ended => Some(GrantSweep::Invalidate("its task has ended")),
        GrantLifetime::OneUse if ended && grant.held_for_operation_id.is_some() => Some(
            GrantSweep::Invalidate("the call it was held for ended without being sent"),
        ),
        GrantLifetime::OneUse
            if ended && matches!(grant.issued_by, GrantIssuer::Approval { .. }) =>
        {
            Some(GrantSweep::Invalidate(
                "the task its answer was given for has ended",
            ))
        }
        GrantLifetime::Session if ended => Some(GrantSweep::Invalidate("its session has ended")),
        // A process's own grant lasts from its operation's authorization to
        // its process's end: ended once both are over.
        GrantLifetime::Operation if ended && matches!(grant.subject, GrantSubject::Process(_)) => {
            Some(GrantSweep::Invalidate(
                "its operation has an outcome and its process has ended",
            ))
        }
        GrantLifetime::Operation if ended => {
            Some(GrantSweep::Invalidate("its operation has an outcome"))
        }
        // Bound only for a plugin's run's grant; any other rule's grant ends by
        // its time alone.
        GrantLifetime::PersistentPolicyDerived
            if ended && matches!(grant.subject, GrantSubject::PluginInstance(_)) =>
        {
            Some(GrantSweep::Invalidate(
                "the plugin's run it was minted for stopped",
            ))
        }
        _ => None,
    }
}

/// The most ancestors [`authority_chain_is_live`] follows. A chain longer
/// than any delegation depth this build mints is refused rather than
/// followed, so a corrupt chain that loops cannot hang a check.
///
/// **Provisional.** Nothing fixes the number, and this build's chains are a
/// few grants long: a root's, a child's derived one level down, and a skill
/// invocation's or an integration session's beneath either, so any bound well
/// above that refuses only a corrupt chain. 64 is the broker's, kept when the
/// MCP gateway and the skill gate, which bounded theirs at 16 grants, came to
/// share this rule.
pub const LONGEST_GRANT_CHAIN: usize = 64;

/// Whether every ancestor of `grant` is still `ACTIVE` and unexpired at
/// `now`: a derived grant is usable only while its whole authority chain is, so
/// a revoked, spent or lapsed ancestor disables it whether or not anything has
/// marked it yet. `get` reads one grant by its id; an ancestor it cannot find
/// breaks the chain. The grant's own status and time are its caller's to check,
/// as the broker's `mismatch` does.
///
/// The one rule for a chain check at use: the broker's, the egress
/// gateway's per-request check of a process's `secrets.use`, the MCP
/// gateway's check of the grants a local server's view rests on, and the
/// skill gate's check of an invocation's grants.
///
/// # Errors
///
/// Returns what `get` returned when a grant could not be read.
pub fn authority_chain_is_live<E>(
    grant: &CapabilityGrant,
    now: Timestamp,
    mut get: impl FnMut(GrantId) -> Result<Option<CapabilityGrant>, E>,
) -> Result<bool, E> {
    let mut next = grant.parent_grant_id;
    for _ in 0..LONGEST_GRANT_CHAIN {
        let Some(id) = next else {
            return Ok(true);
        };
        let Some(ancestor) = get(id)? else {
            return Ok(false);
        };
        let lapsed = ancestor.expires_at.is_some_and(|at| at <= now);
        if ancestor.status != GrantStatus::Active || lapsed {
            return Ok(false);
        }
        next = ancestor.parent_grant_id;
    }
    // Every ancestor the bound allows was followed and found live: the
    // chain is live if it ended there, and refused if it goes on.
    Ok(next.is_none())
}

/// Why an authorization check answered `DENIED`.
///
/// Durable, because `capability.denied` records it, and closed.
/// `APPROVAL_REQUIRED` and `UNSUPPORTED` are deliberately absent: they are
/// outcomes of their own, and a reason that could say "ask a person" would let
/// a caller that only checks for a denial turn a question into a refusal.
///
/// Explanatory only. Nothing consults a reason to decide a later request; what
/// suppresses a repeated attempt is the approval an
/// [`DenialReason::ApprovalDenied`] names, not the reason's spelling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum DenialReason {
    /// No grant covers the request.
    NoMatchingGrant,
    /// A policy rule denies it. Denial dominates.
    PolicyDenied {
        /// The decisive rule: the strongest-layer rule that denied.
        rule_id: PolicyRuleId,
    },
    /// A person already answered `DENIED` to the same capability and resource
    /// in this task, so the broker does not ask again.
    ApprovalDenied {
        /// The approval that was denied.
        approval_id: ApprovalRequestId,
    },
    /// A grant would have applied, and carries a bound this build cannot
    /// enforce. Honouring it while ignoring the bound would authorize more
    /// than the issuer wrote.
    UnenforceableConstraint {
        /// Which bound, by the name of the field that carries it.
        constraint: String,
    },
    /// The subject's profile ceiling does not permit it.
    AboveProfileCeiling,
    /// The parent's grant does not permit delegating this.
    NotDelegable,
    /// The authority state could not be read or written, so nothing could be
    /// decided. Fail closed: no basis for yes.
    StoreUnavailable,
    /// No enforcement exists at all. The answer of a broker that denies
    /// everything, kept distinct from [`DenialReason::NoMatchingGrant`] so a
    /// log can tell "refused" from "nobody is home".
    EnforcementNotImplemented,
}

/// Why a request was refused, in words a model or a person reads: what a
/// refusal says, never the variant's name, which a model reading
/// `NoMatchingGrant` took for its secret being refused.
impl std::fmt::Display for DenialReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMatchingGrant => f.write_str("no grant in this session covers it"),
            Self::PolicyDenied { rule_id } => write!(f, "a policy rule denies it ({rule_id})"),
            Self::ApprovalDenied { approval_id } => write!(
                f,
                "the person declined it earlier in this task ({approval_id}), so they are \
                 not asked again"
            ),
            Self::UnenforceableConstraint { constraint } => write!(
                f,
                "the grant that would allow it carries a bound this build cannot enforce, \
                 `{constraint}`"
            ),
            Self::AboveProfileCeiling => {
                f.write_str("it is above what this agent's profile allows")
            }
            Self::NotDelegable => f.write_str("the grant it would come from cannot be delegated"),
            Self::StoreUnavailable => {
                f.write_str("the authority state could not be read, so nothing could allow it")
            }
            Self::EnforcementNotImplemented => {
                f.write_str("nothing in this build enforces it, so it is refused")
            }
        }
    }
}

impl DenialReason {
    /// A bound this build cannot enforce, named by its field.
    #[must_use]
    pub fn unenforceable(constraint: &str) -> Self {
        Self::UnenforceableConstraint {
            constraint: constraint.to_owned(),
        }
    }

    /// Whether this is an explicit denial: a person or a rule said no.
    ///
    /// Only an explicit denial becomes a `TaskConstraint`. The rest are
    /// absences, and recording one as a constraint would tell an agent
    /// something is forbidden when it has only not been granted.
    #[must_use]
    pub const fn is_explicit(&self) -> bool {
        matches!(
            self,
            Self::PolicyDenied { .. } | Self::ApprovalDenied { .. }
        )
    }
}

/// What a policy rule does when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyEffect {
    /// Permit grant issuance.
    Allow,
    /// Refuse. Denial dominates allowance.
    Deny,
    /// Escalate to the user.
    RequireApproval,
}

/// Which authority layer a policy rule speaks.
///
/// The order is the precedence the restrictive merge applies, strongest first,
/// which is why the vocabulary is both closed and ordered: a weaker layer
/// cannot override a hard deny from a stronger one, and `Ord` here is what lets
/// that be checked rather than asserted.
///
/// Read the derived `Ord` carefully: declaration order is strongest to
/// weakest, so the STRONGEST layer is the SMALLEST value and
/// `CompiledSafety < SessionOverride`. Comparing layers with `>` to mean
/// "wins" is backwards. [`PolicyLayer::outranks`] says it in the direction
/// the documents use.
///
/// Not to be confused with configuration provenance, which records where a
/// setting was read from and includes rungs that carry no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyLayer {
    /// Compiled hard safety constraints. Nothing overrides these.
    CompiledSafety,
    /// System or administrator policy.
    System,
    /// The user's own policy.
    User,
    /// Workspace or project policy.
    Workspace,
    /// Profile policy.
    Profile,
    /// Task policy.
    Task,
    /// A session override, the weakest layer.
    SessionOverride,
}

impl PolicyLayer {
    /// Whether `self` speaks with more authority than `other`.
    ///
    /// Exists so callers never have to remember which way the derived `Ord`
    /// points: the enum declares the vocabulary strongest first, so the
    /// comparison that reads correctly is the reverse of the numeric one.
    #[must_use]
    pub fn outranks(self, other: Self) -> bool {
        self < other
    }
}

/// Which instance a policy rule binds.
///
/// A different question from [`PolicyLayer`]. The layer says whose authority a
/// rule speaks with; the scope says which instance it applies to. A
/// workspace-layer rule names the workspace whose configuration it came from,
/// and a user-layer rule is normally [`PolicyScope::Global`].
///
/// Closed. Every value but `GLOBAL` names one instance of the thing it is
/// spelled after, which is what makes task and session-override layers
/// expressible at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum PolicyScope {
    /// Every request the rule's matcher matches.
    Global,
    /// Requests made with one principal's authority.
    Principal {
        /// The principal.
        principal_id: PrincipalId,
    },
    /// Requests made in one workspace.
    Workspace {
        /// The workspace.
        workspace_id: WorkspaceId,
    },
    /// Requests made for one task.
    Task {
        /// The task.
        task_id: TaskId,
    },
    /// Requests made in one session.
    Session {
        /// The session.
        session_id: SessionId,
    },
}

/// Which resources a policy rule's matcher covers.
///
/// **Provisional.** Matchers are typed per capability where feasible, rather
/// than one universal string pattern, and nothing fixes their exact form. This
/// is the smallest typed matcher that serves, a capability plus the existing
/// typed [`ResourceScope`], rather than a per-namespace taxonomy nobody has
/// asked for.
///
/// `Any` exists because a user's rule that denies `network.connect` everywhere,
/// not for one workspace, cannot be written without it. It is safe in the
/// direction that matters because a rule never becomes authority by itself. An
/// `ALLOW` that matches mints a grant for the *requested* resource, never for
/// "any", so the authority it produces is as narrow as the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ResourceMatch {
    /// Every resource the capability can apply to.
    Any,
    /// Exactly this resource.
    ///
    /// [`ResourceScope::Nothing`] here matches nothing, for the reason it is
    /// the grant default: a half-built rule must not become a broad one.
    Scope {
        /// The resource.
        resource_scope: ResourceScope,
    },
}

impl ResourceMatch {
    /// Whether a request for `requested` falls under this matcher.
    ///
    /// A request scoped to [`ResourceScope::Nothing`] asks for nothing, so
    /// nothing matches it, `Any` included. That keeps an unscoped request from
    /// collecting an `ALLOW` it could then be minted a grant for.
    #[must_use]
    pub fn covers(&self, requested: &ResourceScope) -> bool {
        if *requested == ResourceScope::Nothing {
            return false;
        }
        match self {
            Self::Any => true,
            Self::Scope { resource_scope } => resource_scope.contains(requested),
        }
    }
}

/// A question only policy answers.
///
/// Closed. A setting is never granted, never held, and never reaches the
/// capability broker: the component that consults it evaluates the rules for it
/// directly. A setting joins this list with that component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub enum PolicySetting {
    /// Whether a route that cannot natively honour a requested output schema
    /// may answer it by deterministic fallback parsing. Routing consults it,
    /// per invocation.
    #[serde(rename = "inference.structured_output.fallback_parsing")]
    StructuredOutputFallbackParsing,
    /// Whether the host may provision the managed Python runtime at the first
    /// execution that needs it. Provisioning consults it.
    #[serde(rename = "runtime.python.auto_install")]
    PythonAutoInstall,
    /// Whether a deployment reached in the cloud may be routed. Denied, only
    /// one reached at a loopback or a private address remains. Routing consults
    /// it, per invocation.
    #[serde(rename = "inference.routing.cloud")]
    RoutingCloud,
    /// Whether Anthropic's deployments may be routed to.
    #[serde(rename = "inference.provider.anthropic")]
    ProviderAnthropic,
    /// Whether OpenAI's deployments may be routed to.
    #[serde(rename = "inference.provider.openai")]
    ProviderOpenai,
    /// Whether Google's deployments may be routed to.
    #[serde(rename = "inference.provider.google")]
    ProviderGoogle,
    /// Whether a compatible server's deployments may be routed to.
    #[serde(rename = "inference.provider.openai_compatible")]
    ProviderOpenaiCompatible,
    /// Whether a fallback may reach a model below the workload's configured
    /// minimum quality, fifth step. The fallback chain consults it, per
    /// decision.
    #[serde(rename = "inference.routing.degraded_fallback")]
    RoutingDegradedFallback,
}

impl PolicySetting {
    /// The setting's durable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StructuredOutputFallbackParsing => "inference.structured_output.fallback_parsing",
            Self::PythonAutoInstall => "runtime.python.auto_install",
            Self::RoutingCloud => "inference.routing.cloud",
            Self::ProviderAnthropic => "inference.provider.anthropic",
            Self::ProviderOpenai => "inference.provider.openai",
            Self::ProviderGoogle => "inference.provider.google",
            Self::ProviderOpenaiCompatible => "inference.provider.openai_compatible",
            Self::RoutingDegradedFallback => "inference.routing.degraded_fallback",
        }
    }

    /// What silence answers: whether the setting is permitted when no rule
    /// in force speaks about it.
    ///
    /// Fallback parsing is never assumed. Automatic provisioning is on unless
    /// denied. The cloud and each provider are permitted unless denied, so that
    /// a `DENY` is the narrowing answer a project may give; a degraded fallback
    /// is never assumed. Either way a `DENY` decides.
    #[must_use]
    pub const fn permitted_by_default(self) -> bool {
        match self {
            Self::StructuredOutputFallbackParsing | Self::RoutingDegradedFallback => false,
            Self::PythonAutoInstall
            | Self::RoutingCloud
            | Self::ProviderAnthropic
            | Self::ProviderOpenai
            | Self::ProviderGoogle
            | Self::ProviderOpenaiCompatible => true,
        }
    }

    /// The setting a durable name denotes, if any.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::StructuredOutputFallbackParsing,
            Self::PythonAutoInstall,
            Self::RoutingCloud,
            Self::ProviderAnthropic,
            Self::ProviderOpenai,
            Self::ProviderGoogle,
            Self::ProviderOpenaiCompatible,
            Self::RoutingDegradedFallback,
        ]
        .into_iter()
        .find(|s| s.name() == name)
    }

    /// Whether a project's own policy may permit it. Fallback parsing and a
    /// degraded fallback each widen which models may answer, so a project's
    /// `ALLOW` of either is ignored, trusted or not, and only its `DENY` is
    /// heard; every other setting's narrowing answer is its `DENY` already.
    #[must_use]
    pub const fn project_may_permit(self) -> bool {
        !matches!(
            self,
            Self::StructuredOutputFallbackParsing | Self::RoutingDegradedFallback
        )
    }
}

impl std::fmt::Display for PolicySetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What a policy rule applies.
///
/// Two forms. A capability matcher is **provisional**, for the reason
/// [`ResourceMatch`] gives: the capability is matched exactly, so
/// `filesystem.read` does not match `filesystem.write`, and no wildcard over
/// actions exists, because a namespace-wide rule is a broader authority
/// decision than anything the documents have asked for.
///
/// Untagged, so a capability matcher serializes exactly as the single form it
/// replaced did (`{"capability", "resource"}`), and every `policy.rule.created`
/// already in a ledger decodes unchanged. The forms share no field, so decoding
/// cannot confuse one for the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum PolicyMatcher {
    /// A capability over a resource.
    Capability {
        /// The capability the rule speaks about.
        capability: Capability,
        /// Which resources it covers.
        resource: ResourceMatch,
    },
    /// A named policy setting. It has no resource.
    Setting {
        /// The setting the rule speaks about.
        setting: PolicySetting,
    },
}

impl PolicyMatcher {
    /// Whether `target` falls under this matcher.
    ///
    /// A capability matcher never matches a setting, or the reverse: the two
    /// are different questions, and no rule answers both.
    #[must_use]
    pub fn matches(&self, target: &PolicyTarget<'_>) -> bool {
        match (self, target) {
            (
                Self::Capability {
                    capability,
                    resource,
                },
                PolicyTarget::Capability {
                    capability: requested,
                    resource_scope,
                },
            ) => capability == *requested && resource.covers(resource_scope),
            (Self::Setting { setting }, PolicyTarget::Setting(requested)) => setting == requested,
            _ => false,
        }
    }

    /// Whether this matcher speaks about `target`'s capability over a
    /// resource that cannot be judged: a scope naming a wildcard on a public
    /// suffix ([`ResourceScope::public_suffix_wildcard`]). What a rule does
    /// then is [`PolicyRule::applies_to`]'s to say.
    #[must_use]
    pub fn unjudged(&self, target: &PolicyTarget<'_>) -> bool {
        match (self, target) {
            (
                Self::Capability {
                    capability,
                    resource: ResourceMatch::Scope { resource_scope },
                },
                PolicyTarget::Capability {
                    capability: requested,
                    ..
                },
            ) => capability == *requested && resource_scope.public_suffix_wildcard().is_some(),
            _ => false,
        }
    }

    /// The capability this matcher speaks about, if it is a capability matcher.
    #[must_use]
    pub const fn capability(&self) -> Option<&Capability> {
        match self {
            Self::Capability { capability, .. } => Some(capability),
            Self::Setting { .. } => None,
        }
    }
}

/// A rule that influences whether grants may be issued.
///
/// A rule is policy, not authority, and the two are kept apart:
/// "Permissions describe authority. Capability grants instantiate authority."
/// An `ALLOW` that matches a request lets the host mint a [`CapabilityGrant`]
/// for it; the rule itself authorizes nothing, which is why a persistent
/// approval becomes one of these rather than an immortal grant.
///
/// The restrictive merge that combines rules lives in `oath-execution`. What
/// this record carries is what that merge needs to be explained afterwards:
/// whose authority the rule spoke with ([`PolicyRule::source`]), which
/// instance it bound to ([`PolicyRule::scope`]), and whether its origin was
/// trusted when it was loaded ([`PolicyRule::trusted`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PolicyRule {
    /// Stable identity.
    pub id: PolicyRuleId,
    /// Which instance the rule binds to.
    pub scope: PolicyScope,
    /// What the rule does when it matches.
    pub effect: PolicyEffect,
    /// What the rule applies to.
    pub matcher: PolicyMatcher,
    /// How a grant minted under the rule is narrowed.
    ///
    /// Only an `ALLOW` mints, so only an `ALLOW`'s constraints reach a grant.
    /// They intersect with any other matching `ALLOW`'s rather than replacing
    /// them, because a narrowing is a restriction and restrictions accumulate.
    pub constraints: GrantConstraints,
    /// Which authority layer the rule speaks with.
    pub source: PolicyLayer,
    /// Orders rules within one layer.
    ///
    /// **Provisional.** Nothing fixes a priority's type or direction. Higher is
    /// considered first. It decides which of several matching rules with the
    /// same effect is cited, as the minting rule and in an explanation, and
    /// nothing else: it can never make an `ALLOW` beat a `DENY`, because deny
    /// dominates allow, and a priority able to override that would make the
    /// rule depend on how rules happened to be numbered.
    pub priority: i32,
    /// Whether the rule's origin was trusted when the rule was loaded.
    ///
    /// Origin trust, not belief. Configuration read from a workspace with no
    /// trust record loads untrusted, and that is applied once, in the merge: an
    /// untrusted rule's `DENY` is honoured and any other effect is ignored.
    /// Recording it here rather than re-deciding it at each evaluation is what
    /// lets an explanation say a rule matched and was discounted, rather than
    /// appearing not to match.
    pub trusted: bool,
    /// The approval whose `ALLOWED_POLICY` resolution created the rule, if one
    /// did.
    ///
    /// What lets a persistent approval take effect at all. The merge ranks
    /// `REQUIRE_APPROVAL` above `ALLOW`, so an allow that records its approval
    /// is what answers the rule that asked, standing. It answers only a
    /// requirement from its own layer or a weaker one, and never a denial.
    pub approved_by: Option<ApprovalRequestId>,
    /// The policy file the rule was read from. Absent on a rule an approval
    /// created.
    pub provenance: Option<String>,
    /// When the rule was created.
    pub created_at: Timestamp,
    /// When the rule was withdrawn, if it has been. A withdrawn rule is kept
    /// and takes part in no evaluation.
    pub revoked_at: Option<Timestamp>,
}

impl PolicyRule {
    /// The setting it speaks about; none for one about a capability.
    #[must_use]
    pub const fn setting(&self) -> Option<PolicySetting> {
        match self.matcher {
            PolicyMatcher::Setting { setting } => Some(setting),
            PolicyMatcher::Capability { .. } => None,
        }
    }

    /// Whether the rule takes part in evaluation at `now`.
    ///
    /// A withdrawal dated in the future has not happened yet, for the reason
    /// [`crate::workspace::WorkspaceTrust::is_in_force`] gives.
    #[must_use]
    pub fn is_in_force(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none_or(|revoked_at| revoked_at > now)
    }

    /// Whether this rule applies to a request at all.
    ///
    /// Scope and matcher only. Trust is deliberately not consulted: an
    /// untrusted rule still *applies*, and the merge decides what its effect
    /// is worth. Filtering it out here would lose the fact that it matched.
    ///
    /// A scope naming an instance the request does not carry cannot be
    /// evaluated, and the answer then depends on the effect. An `ALLOW` does
    /// not apply, because authority nobody can show belongs here is not
    /// authority. A `DENY` or `REQUIRE_APPROVAL` does, because a restriction
    /// that silently lapsed whenever a caller omitted a field would be a
    /// restriction any caller could opt out of. That over-restricts a request
    /// that happens to be unrelated, which is the failure fail-closed asks for:
    /// a default that cannot evaluate policy denies.
    ///
    /// A resource the rule names that cannot be judged is read the same way:
    /// a `Network` scope naming a wildcard on a public suffix, stored before
    /// the parser refused one. An `ALLOW` on it applies to nothing; a `DENY` or
    /// `REQUIRE_APPROVAL` applies to every request for its capability.
    #[must_use]
    pub fn applies_to(&self, request: &PolicySubject<'_>) -> bool {
        fn binds<T: PartialEq>(named: T, carried: Option<T>, restrictive: bool) -> bool {
            carried.map_or(restrictive, |carried| carried == named)
        }
        let restrictive = self.effect != PolicyEffect::Allow;
        let in_scope = match self.scope {
            PolicyScope::Global => true,
            PolicyScope::Principal { principal_id } => principal_id == request.principal_id,
            PolicyScope::Workspace { workspace_id } => {
                binds(workspace_id, request.workspace_id, restrictive)
            }
            PolicyScope::Task { task_id } => binds(task_id, request.task_id, restrictive),
            PolicyScope::Session { session_id } => {
                binds(session_id, request.session_id, restrictive)
            }
        };
        in_scope
            && if self.matcher.unjudged(&request.target) {
                restrictive
            } else {
                self.matcher.matches(&request.target)
            }
    }
}

/// What a policy rule is matched against.
///
/// The instances a request belongs to, so that a scoped rule can tell whether
/// it binds. An instance the caller does not know is `None`; what a scoped rule
/// does with that is [`PolicyRule::applies_to`]'s to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicySubject<'a> {
    /// Whose authority is being exercised.
    pub principal_id: PrincipalId,
    /// The session the request is made in, if known.
    pub session_id: Option<SessionId>,
    /// The task the request is made for, if known.
    pub task_id: Option<TaskId>,
    /// The workspace the request is made in, if known.
    pub workspace_id: Option<WorkspaceId>,
    /// What is being asked about.
    pub target: PolicyTarget<'a>,
}

/// What a policy question is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyTarget<'a> {
    /// A capability over a resource: the broker's question.
    Capability {
        /// What operation class is asked for.
        capability: &'a Capability,
        /// What it would apply to.
        resource_scope: &'a ResourceScope,
    },
    /// A policy setting: a question only policy answers.
    Setting(PolicySetting),
}

/// How an approval request was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalResolution {
    /// Refused.
    Denied,
    /// Mints a [`GrantLifetime::OneUse`] grant.
    AllowedOnce,
    /// Mints a [`GrantLifetime::Task`] grant.
    AllowedTask,
    /// Mints a [`GrantLifetime::Session`] grant.
    ///
    /// The widest choice that is still a grant, and the only one that outlives
    /// the task that asked for it: cancelling the task leaves it standing. The
    /// design names the one-use and task cases; this one is `SESSION` lifetime
    /// reached through an approval rather than through host configuration.
    AllowedSession,
    /// Creates a reusable policy rule.
    AllowedPolicy,
}

impl ApprovalResolution {
    /// The grant lifetime this resolution mints, if it mints one directly.
    ///
    /// Approval mints scoped authority and MUST NOT be implemented by disabling
    /// the sandbox. A persistent choice creates *policy*, not an immortal grant
    /// — hence [`ApprovalResolution::AllowedPolicy`] mints nothing here.
    #[must_use]
    pub const fn minted_lifetime(self) -> Option<GrantLifetime> {
        match self {
            Self::Denied | Self::AllowedPolicy => None,
            Self::AllowedOnce => Some(GrantLifetime::OneUse),
            Self::AllowedTask => Some(GrantLifetime::Task),
            Self::AllowedSession => Some(GrantLifetime::Session),
        }
    }
}

/// How much is at stake in an approval.
///
/// Closed. Risk is explanatory and policy input **only**: it does not mint
/// authority and does not replace capability or policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalRisk {
    /// Little consequence if wrong.
    Low,
    /// Ordinary consequence.
    Medium,
    /// Serious or hard-to-reverse consequence.
    High,
    /// Irreversible, or reaching outside the workspace in a way that cannot be
    /// undone.
    Critical,
    /// Not classified. Never treated as low.
    Unknown,
}

/// Where a request got to.
///
/// Distinct from [`ApprovalResolution`], which is what a decider decided. An
/// approval that expired unanswered, or that was cancelled with its task, is
/// not the same fact as one a person denied, and deriving the three from an
/// absent resolution would lose that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalStatus {
    /// Raised, nobody has answered.
    Pending,
    /// A decider answered. The resolution is present.
    Resolved,
    /// Nobody answered in time.
    Expired,
    /// Withdrawn before an answer, normally because its task ended.
    Cancelled,
}

/// What a call would change of a file, worked out as its person is asked about it and nothing of it done:
/// what they are shown, and what the call is held to once they allow it. A file that is another by then is
/// not the one they said yes of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AskedChange {
    /// The file, where it is in the folder.
    pub path: String,
    /// The path the call names, where a link leads from that to the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<String>,
    /// Where the file is moved to, where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<String>,
    /// Whether it is a file that was not there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub creates: bool,
    /// Whether the file is taken away.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deletes: bool,
    /// What the file was then. Absent where that could not be told, and no file is then the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub was: Option<FileWas>,
    /// The difference, unified, kept as an artifact. Absent where the content stays as it is, where it holds
    /// what looks like a secret, and where the change would not be made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_artifact_id: Option<crate::ids::ArtifactId>,
    /// Whether the file holds what looks like a secret, of which no content is kept or shown before its person
    /// allows its read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
    /// Whether the difference could not be kept to be shown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unkept: bool,
    /// Why the change would not be made, the folder being as it was, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// What a file was as its person was asked about a change of it ([`AskedChange`]). Closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileWas {
    /// Not there.
    Absent,
    /// One of this content.
    Content {
        /// Its digest, as a read of it gives it.
        digest: String,
    },
    /// One of this status, for a file whose content is a secret: its identity, its size and its times, which
    /// say nothing of what it holds.
    Status {
        /// They, in one word.
        stamp: String,
    },
}

/// A request to escalate authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalRequest {
    /// Stable identity.
    pub id: ApprovalRequestId,
    /// Whose authority is being asked for.
    pub principal_id: PrincipalId,
    /// The agent that hit the missing capability.
    pub requesting_agent_id: AgentId,
    /// The task being performed.
    pub task_id: TaskId,
    /// The operation that stalled, if any.
    pub operation_id: Option<OperationId>,
    /// The capability being requested.
    pub capability: Capability,
    /// What it would apply to.
    pub resource_scope: ResourceScope,
    /// Why it is being requested.
    pub reason: String,
    /// How much is at stake, for presentation and policy.
    pub risk: ApprovalRisk,
    /// Where the request got to.
    pub status: ApprovalStatus,
    /// When it was raised.
    pub created_at: Timestamp,
    /// When it stops being answerable, if it is still pending then. Absent on a
    /// request raised before the field existed, which never expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// When it was decided. Set with `resolution`, and only when
    /// [`ApprovalStatus::Resolved`].
    pub resolved_at: Option<Timestamp>,
    /// The decision, once made.
    pub resolution: Option<ApprovalResolution>,
    /// The principal that answered, set with `resolution`. An answer over the
    /// client protocol takes it from the connection's peer identity, never from
    /// anything the client says.
    pub resolved_by: Option<PrincipalId>,
    /// The client that gave the answer, by the name it gave at connection,
    /// set with `resolution` when a client gave it. Says where an answer came
    /// from and authorizes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_via: Option<String>,
    /// The integration or executable skill whose call asked, so a person is
    /// shown its identity and version. Absent for every other request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<crate::ids::ExtensionId>,
    /// The taint it is asked for, when the built-in taint rule asks it
    /// ([`BUILT_IN_TAINT_RULE`]): its task read private data, and an open-world
    /// send is asked about whatever a standing answer or a policy file's
    /// `ALLOW` says. Answered once or for its task alone ([`Self::offers`]),
    /// and only such an answer answers the rule. Absent for every other
    /// request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<crate::task::TaintKind>,
    /// What its call would change of a file, for a question about a patch. Absent for every other request, and
    /// on one raised before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Box<AskedChange>>,
}

impl ApprovalRequest {
    /// Whether this request may be answered `resolution`
    /// ([`answer_offered_for`]).
    #[must_use]
    pub fn offers(&self, resolution: ApprovalResolution) -> bool {
        answer_offered_for(&self.capability, self.taint, resolution)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A refusal's reason reaches a model and a person as words: none reads as
    // its variant's name, which a model reading `NoMatchingGrant` took for its
    // secret being refused. A reason added later must be worded here too.
    #[test]
    fn every_denial_reason_is_worded_for_the_model() {
        let reasons = [
            DenialReason::NoMatchingGrant,
            DenialReason::PolicyDenied {
                rule_id: PolicyRuleId::generate(),
            },
            DenialReason::ApprovalDenied {
                approval_id: ApprovalRequestId::generate(),
            },
            DenialReason::unenforceable("max_bytes"),
            DenialReason::AboveProfileCeiling,
            DenialReason::NotDelegable,
            DenialReason::StoreUnavailable,
            DenialReason::EnforcementNotImplemented,
        ];
        for reason in reasons {
            match &reason {
                DenialReason::NoMatchingGrant
                | DenialReason::PolicyDenied { .. }
                | DenialReason::ApprovalDenied { .. }
                | DenialReason::UnenforceableConstraint { .. }
                | DenialReason::AboveProfileCeiling
                | DenialReason::NotDelegable
                | DenialReason::StoreUnavailable
                | DenialReason::EnforcementNotImplemented => {}
            }
            let words = reason.to_string();
            let debug = format!("{reason:?}");
            let variant = debug.split([' ', '{', '(']).next().unwrap();
            assert!(!words.contains(variant), "{words}");
            assert!(words.split_whitespace().count() >= 4, "{words}");
        }
        assert_eq!(
            DenialReason::NoMatchingGrant.to_string(),
            "no grant in this session covers it"
        );
    }

    fn swept(lifetime: GrantLifetime, issued_by: GrantIssuer) -> CapabilityGrant {
        CapabilityGrant {
            id: GrantId::generate(),
            principal_id: crate::principal::LOCAL_USER,
            subject: GrantSubject::Agent(AgentId::generate()),
            capability: "filesystem.read".parse().unwrap(),
            resource_scope: ResourceScope::Nothing,
            constraints: GrantConstraints::default(),
            issued_by,
            reason: "a test".to_owned(),
            parent_grant_id: None,
            lifetime,
            delegation_policy: DelegationPolicy {
                allowed: false,
                max_depth: 0,
            },
            created_at: Timestamp::UNIX_EPOCH,
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        }
    }

    fn by_policy() -> GrantIssuer {
        GrantIssuer::Policy {
            rule_id: PolicyRuleId::generate(),
        }
    }

    fn by_approval() -> GrantIssuer {
        GrantIssuer::Approval {
            approval_id: ApprovalRequestId::generate(),
        }
    }

    fn later() -> Timestamp {
        Timestamp::from_unix_nanos(10_000_000_000).unwrap()
    }

    // A question the built-in taint rule asked is answered once, for its task,
    // or denied, never for a session or from now on, so no answer to it
    // outlives its task; and a secret's value stays once or denied whether or
    // not its task is tainted.
    #[test]
    fn a_taints_question_is_answered_once_for_its_task_or_denied() {
        use ApprovalResolution as R;
        let write: Capability = "integration.mcp.write".parse().unwrap();
        let reveal: Capability = "secrets.reveal".parse().unwrap();
        let taint = Some(crate::task::TaintKind::PrivateData);
        for (resolution, tainted, plain, revealed) in [
            (R::AllowedOnce, true, true, true),
            (R::AllowedTask, true, true, false),
            (R::AllowedSession, false, true, false),
            (R::AllowedPolicy, false, true, false),
            (R::Denied, true, true, true),
        ] {
            assert_eq!(answer_offered_for(&write, taint, resolution), tainted);
            assert_eq!(answer_offered_for(&write, None, resolution), plain);
            assert_eq!(answer_offered(&write, resolution), plain);
            assert_eq!(answer_offered_for(&reveal, taint, resolution), revealed);
        }
        assert_ne!(BUILT_IN_TAINT_RULE, BUILT_IN_INTEGRATION_RULE);
        assert!(
            built_in_rules(&write)
                .iter()
                .all(|r| r.id != BUILT_IN_TAINT_RULE),
            "the taint rule is the broker's, never a stored or listed one"
        );
    }

    // The evidence rule is the broker's, as the taint rule is, never stored or
    // listed among the rules a capability carries, and its identity is no other
    // built-in rule's.
    #[test]
    fn the_evidence_rule_is_the_brokers_and_its_own() {
        let ids = [
            BUILT_IN_PUBLISH_RULE,
            BUILT_IN_INTEGRATION_RULE,
            BUILT_IN_REMOTE_DELEGATION_RULE,
            BUILT_IN_PROGRAM_DELEGATION_RULE,
            BUILT_IN_PROGRAM_SEARCH_RULE,
            BUILT_IN_CREDENTIAL_RULE,
            BUILT_IN_PROTECTED_PATH_RULE,
            BUILT_IN_SECRET_PATH_RULE,
            BUILT_IN_PROCESS_ELEVATION_RULE,
            BUILT_IN_REVEAL_RULE,
            BUILT_IN_TAINT_RULE,
            BUILT_IN_EVIDENCE_RULE,
            HOST_CONFIGURATION_RULE,
        ];
        let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(distinct.len(), ids.len());
        let publish: Capability = "workspace.publish".parse().unwrap();
        let rules = built_in_rules(&publish);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, BUILT_IN_PUBLISH_RULE);
    }

    // A derived grant is live only while every ancestor is ACTIVE and
    // unexpired; a revoked, spent, invalid or lapsed ancestor anywhere up the
    // chain, a missing one, or a chain that loops, disables it.
    #[test]
    fn a_derived_grant_is_live_only_while_its_whole_chain_is() {
        let root = swept(GrantLifetime::Session, by_policy());
        let mut middle = swept(GrantLifetime::TimeLease, by_approval());
        middle.parent_grant_id = Some(root.id);
        middle.expires_at = Some(later());
        let mut leaf = swept(GrantLifetime::Operation, by_approval());
        leaf.parent_grant_id = Some(middle.id);
        let live = |chain: &[&CapabilityGrant], now: Timestamp| {
            authority_chain_is_live(&leaf, now, |id| {
                Ok::<_, ()>(chain.iter().find(|g| g.id == id).map(|g| (*g).clone()))
            })
            .unwrap()
        };
        let before = Timestamp::from_unix_nanos(1).unwrap();
        assert!(live(&[&root, &middle], before));
        // The middle's lease lapsed.
        assert!(!live(&[&root, &middle], later()));
        // The root revoked, spent or invalid, two steps up.
        for status in [
            GrantStatus::Revoked,
            GrantStatus::Consumed,
            GrantStatus::Expired,
            GrantStatus::Invalid,
        ] {
            let mut ended = root.clone();
            ended.status = status;
            assert!(!live(&[&ended, &middle], before), "{status:?}");
        }
        // An ancestor not found.
        assert!(!live(&[&middle], before));
        // A chain that loops is refused rather than followed for ever.
        let mut looping = root.clone();
        looping.parent_grant_id = Some(middle.id);
        assert!(!live(&[&looping, &middle], before));
        // A grant with no parent has nothing above it to end.
        assert!(
            authority_chain_is_live(&root, later(), |_| Ok::<_, ()>(None)).unwrap(),
            "no parent"
        );
    }

    // The bound counts ancestors, and a chain whose every ancestor the bound
    // allows was followed and found live is live; only one that goes on past
    // the bound is refused. Before the three checks shared this rule, the
    // broker's refused a chain of exactly the bound, and the MCP gateway's and
    // the skill gate's did not.
    #[test]
    fn a_chain_of_exactly_the_longest_ancestors_is_followed_and_one_more_is_refused() {
        let chain_of = |ancestors: usize| {
            let mut grants = vec![swept(GrantLifetime::Session, by_policy())];
            for _ in 0..ancestors {
                let mut child = swept(GrantLifetime::Session, by_approval());
                child.parent_grant_id = Some(grants.last().unwrap().id);
                grants.push(child);
            }
            let leaf = grants.pop().unwrap();
            authority_chain_is_live(&leaf, later(), |id| {
                Ok::<_, ()>(grants.iter().find(|g| g.id == id).cloned())
            })
            .unwrap()
        };
        assert!(chain_of(LONGEST_GRANT_CHAIN), "exactly the bound");
        assert!(!chain_of(LONGEST_GRANT_CHAIN + 1), "one past it");
    }

    // A grant past its time is EXPIRED, a time lease among them, before
    // anything else is asked of it.
    #[test]
    fn a_grant_past_its_time_is_expired_whatever_else_holds() {
        for lifetime in [
            GrantLifetime::TimeLease,
            GrantLifetime::Task,
            GrantLifetime::Session,
            GrantLifetime::PersistentPolicyDerived,
        ] {
            let mut grant = swept(lifetime, by_policy());
            grant.expires_at = Some(Timestamp::from_unix_nanos(1).unwrap());
            assert_eq!(
                sweep_grant(
                    &grant,
                    later(),
                    Some(GrantStatus::Revoked),
                    GrantBound::Ended
                ),
                Some(GrantSweep::Expire),
                "{lifetime:?}"
            );
            grant.expires_at = Some(later());
            assert_eq!(
                sweep_grant(
                    &grant,
                    Timestamp::from_unix_nanos(1).unwrap(),
                    None,
                    GrantBound::Live
                ),
                None,
                "{lifetime:?}: not yet"
            );
        }
    }

    // Only an ACTIVE grant moves.
    #[test]
    fn a_grant_already_ended_or_spent_is_left() {
        for status in [
            GrantStatus::Revoked,
            GrantStatus::Consumed,
            GrantStatus::Expired,
            GrantStatus::Invalid,
        ] {
            let mut grant = swept(GrantLifetime::Turn, by_policy());
            grant.status = status;
            grant.expires_at = Some(Timestamp::from_unix_nanos(1).unwrap());
            assert_eq!(
                sweep_grant(
                    &grant,
                    later(),
                    Some(GrantStatus::Revoked),
                    GrantBound::Ended
                ),
                None
            );
        }
    }

    // A grant derived from one no longer active is INVALID. The design lists no
    // spent parent, and none can occur.
    #[test]
    fn a_grant_whose_parent_is_no_longer_active_is_invalid() {
        let grant = swept(GrantLifetime::Session, by_policy());
        for parent in [
            GrantStatus::Revoked,
            GrantStatus::Expired,
            GrantStatus::Invalid,
        ] {
            assert!(matches!(
                sweep_grant(&grant, later(), Some(parent), GrantBound::Live),
                Some(GrantSweep::Invalidate(_))
            ));
        }
        for parent in [GrantStatus::Active, GrantStatus::Consumed] {
            assert_eq!(
                sweep_grant(&grant, later(), Some(parent), GrantBound::Live),
                None
            );
        }
    }

    // A task's, a session's and an operation's grant end with their bound, and
    // only when it has ended; an interrupted task has not, so its grants and an
    // unspent answer stay.
    #[test]
    fn a_bound_grant_is_invalid_once_its_bound_has_ended_and_not_before() {
        for (lifetime, issued_by) in [
            (GrantLifetime::Task, by_approval()),
            (GrantLifetime::Session, by_policy()),
            (GrantLifetime::Operation, by_policy()),
            (GrantLifetime::OneUse, by_approval()),
        ] {
            let grant = swept(lifetime, issued_by);
            assert!(
                matches!(
                    sweep_grant(&grant, later(), None, GrantBound::Ended),
                    Some(GrantSweep::Invalidate(_))
                ),
                "{lifetime:?}"
            );
            assert_eq!(
                sweep_grant(&grant, later(), None, GrantBound::Live),
                None,
                "{lifetime:?}"
            );
            assert_eq!(
                sweep_grant(&grant, later(), None, GrantBound::Unbound),
                None,
                "{lifetime:?}: nothing found, nothing invented"
            );
        }
        // A one-use grant no approval minted is bounded by nothing the sweep
        // can read.
        assert_eq!(
            sweep_grant(
                &swept(GrantLifetime::OneUse, by_policy()),
                later(),
                None,
                GrantBound::Ended
            ),
            None
        );
    }

    // No build mints a turn's grant, and the check at use refuses one; the
    // sweep marks any it finds.
    #[test]
    fn a_turns_grant_is_invalid_on_sight_and_a_lease_ends_only_by_its_time() {
        assert!(matches!(
            sweep_grant(
                &swept(GrantLifetime::Turn, by_policy()),
                later(),
                None,
                GrantBound::Unbound
            ),
            Some(GrantSweep::Invalidate(_))
        ));
        for lifetime in [
            GrantLifetime::TimeLease,
            GrantLifetime::PersistentPolicyDerived,
        ] {
            assert_eq!(
                sweep_grant(
                    &swept(lifetime, by_policy()),
                    later(),
                    None,
                    GrantBound::Ended
                ),
                None
            );
        }
    }

    // A plugin's run's grant serves that run, and is ended once the run has
    // stopped; a rule's grant to anyone else still ends by its time alone.
    #[test]
    fn a_plugin_runs_grant_ends_with_its_run() {
        let mut grant = swept(GrantLifetime::PersistentPolicyDerived, by_policy());
        grant.subject = GrantSubject::PluginInstance(crate::ids::PluginInstanceId::generate());
        assert!(matches!(
            sweep_grant(&grant, later(), None, GrantBound::Ended),
            Some(GrantSweep::Invalidate(_))
        ));
        assert_eq!(sweep_grant(&grant, later(), None, GrantBound::Live), None);
    }

    #[test]
    fn capability_round_trips_through_its_textual_form() {
        let cap = Capability::new(CapabilityNamespace::Filesystem, "read").unwrap();
        assert_eq!(cap.to_string(), "filesystem.read");
        assert_eq!("filesystem.read".parse::<Capability>().unwrap(), cap);
        let nested = "integration.github.issue.create"
            .parse::<Capability>()
            .unwrap();
        assert_eq!(nested.namespace(), CapabilityNamespace::Integration);
        assert_eq!(nested.action(), "github.issue.create");
    }

    #[test]
    fn capability_rejects_an_unknown_namespace() {
        assert!("nonsense.read".parse::<Capability>().is_err());
        assert!("filesystem".parse::<Capability>().is_err());
        assert!(Capability::new(CapabilityNamespace::Filesystem, "").is_err());
        assert!(Capability::new(CapabilityNamespace::Filesystem, "Read").is_err());
    }

    #[test]
    fn defaults_fail_closed() {
        // A partially constructed grant must authorize nothing and delegate
        // nothing.
        assert_eq!(ResourceScope::default(), ResourceScope::Nothing);
        assert_eq!(
            DelegationPolicy::default(),
            DelegationPolicy {
                allowed: false,
                max_depth: 0
            }
        );
    }

    #[test]
    fn constraints_default_to_unbounded_but_never_widen_a_parent() {
        // An absent bound means "not constrained at this level", which is not the
        // same as permission to exceed a parent's bound.
        let parent = GrantConstraints {
            max_operations: Some(10),
            ..Default::default()
        };
        let child = GrantConstraints {
            max_operations: Some(3),
            max_bytes: Some(1024),
            ..Default::default()
        };
        let effective = parent.intersect(child);
        assert_eq!(effective.max_operations, Some(3));
        assert_eq!(effective.max_bytes, Some(1024));

        let greedy = GrantConstraints {
            max_operations: Some(500),
            ..Default::default()
        };
        assert_eq!(parent.intersect(greedy).max_operations, Some(10));
    }

    #[test]
    fn read_only_is_a_restriction_so_either_side_can_impose_it() {
        let permissive = GrantConstraints::default();
        let restricted = GrantConstraints {
            read_only: true,
            ..Default::default()
        };
        assert!(permissive.intersect(restricted).read_only);
        assert!(restricted.intersect(permissive).read_only);
        assert!(!permissive.intersect(permissive).read_only);
    }

    #[test]
    fn a_persistent_approval_creates_policy_rather_than_an_immortal_grant() {
        assert_eq!(ApprovalResolution::AllowedPolicy.minted_lifetime(), None);
        assert_eq!(
            ApprovalResolution::AllowedOnce.minted_lifetime(),
            Some(GrantLifetime::OneUse)
        );
        assert_eq!(
            ApprovalResolution::AllowedTask.minted_lifetime(),
            Some(GrantLifetime::Task)
        );
        assert_eq!(ApprovalResolution::Denied.minted_lifetime(), None);
    }

    #[test]
    fn a_session_approval_outlives_the_task_that_asked() {
        // The point of the variant is that it is NOT the task lifetime: if
        // this ever mints `Task`, the widest non-policy choice silently becomes
        // the middle one and a decider who chose "for this session" gets
        // something narrower than they were shown.
        assert_eq!(
            ApprovalResolution::AllowedSession.minted_lifetime(),
            Some(GrantLifetime::Session)
        );
        assert_ne!(
            ApprovalResolution::AllowedSession.minted_lifetime(),
            ApprovalResolution::AllowedTask.minted_lifetime()
        );
        // Still not policy: policy is about standing rules, and a session
        // grant expires with the session.
        assert!(
            ApprovalResolution::AllowedSession
                .minted_lifetime()
                .is_some()
        );
    }

    #[test]
    fn the_strongest_policy_layer_is_the_smallest_value() {
        // The enum declares the vocabulary strongest first, so the derived
        // `Ord` runs opposite to intuition. Pinned here because a later `#[derive]`
        // reshuffle or an alphabetised enum would invert which layer wins a
        // restrictive merge, and nothing else in the type would complain.
        assert!(PolicyLayer::CompiledSafety < PolicyLayer::System);
        assert!(PolicyLayer::System < PolicyLayer::User);
        assert!(PolicyLayer::User < PolicyLayer::Workspace);
        assert!(PolicyLayer::Workspace < PolicyLayer::Profile);
        assert!(PolicyLayer::Profile < PolicyLayer::Task);
        assert!(PolicyLayer::Task < PolicyLayer::SessionOverride);

        assert!(PolicyLayer::CompiledSafety.outranks(PolicyLayer::SessionOverride));
        assert!(!PolicyLayer::SessionOverride.outranks(PolicyLayer::CompiledSafety));
        assert!(!PolicyLayer::User.outranks(PolicyLayer::User));
    }

    #[test]
    fn an_unanswered_approval_is_not_a_denial() {
        // The reason `status` exists at all. Before it, all three of these were
        // "resolution is None" and a caller could only read that as undecided,
        // so an expiry and a cancellation were indistinguishable from a request
        // still waiting for a person.
        for status in [
            ApprovalStatus::Pending,
            ApprovalStatus::Expired,
            ApprovalStatus::Cancelled,
        ] {
            assert_ne!(status, ApprovalStatus::Resolved);
        }
        assert_ne!(ApprovalStatus::Expired, ApprovalStatus::Cancelled);
    }

    fn rule(scope: PolicyScope, effect: PolicyEffect, resource: ResourceMatch) -> PolicyRule {
        PolicyRule {
            id: PolicyRuleId::generate(),
            scope,
            effect,
            matcher: PolicyMatcher::Capability {
                capability: "network.connect".parse().unwrap(),
                resource,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: Timestamp::UNIX_EPOCH,
            revoked_at: None,
        }
    }

    struct Asking {
        principal_id: PrincipalId,
        task_id: TaskId,
        workspace_id: WorkspaceId,
        capability: Capability,
        resource_scope: ResourceScope,
    }

    impl Asking {
        fn new() -> Self {
            let workspace_id = WorkspaceId::generate();
            Self {
                principal_id: PrincipalId::generate(),
                task_id: TaskId::generate(),
                workspace_id,
                capability: "network.connect".parse().unwrap(),
                resource_scope: ResourceScope::Workspace { workspace_id },
            }
        }

        fn subject(&self) -> PolicySubject<'_> {
            PolicySubject {
                principal_id: self.principal_id,
                session_id: None,
                task_id: Some(self.task_id),
                workspace_id: Some(self.workspace_id),
                target: PolicyTarget::Capability {
                    capability: &self.capability,
                    resource_scope: &self.resource_scope,
                },
            }
        }
    }

    #[test]
    fn a_rule_matches_only_the_capability_it_names() {
        // Matchers are typed per capability. No action wildcard exists, so a
        // rule about network.connect is silent about network.listen.
        let asking = Asking::new();
        let deny = rule(PolicyScope::Global, PolicyEffect::Deny, ResourceMatch::Any);
        assert!(deny.applies_to(&asking.subject()));

        let listen: Capability = "network.listen".parse().unwrap();
        let other = PolicySubject {
            target: PolicyTarget::Capability {
                capability: &listen,
                resource_scope: &asking.resource_scope,
            },
            ..asking.subject()
        };
        assert!(!deny.applies_to(&other));
    }

    #[test]
    fn a_setting_rule_and_a_capability_rule_never_answer_each_others_question() {
        // Two forms, two questions. A rule about a capability says nothing
        // about a setting, and the reverse.
        let asking = Asking::new();
        let mut setting_rule = rule(PolicyScope::Global, PolicyEffect::Allow, ResourceMatch::Any);
        setting_rule.matcher = PolicyMatcher::Setting {
            setting: PolicySetting::StructuredOutputFallbackParsing,
        };
        assert!(!setting_rule.applies_to(&asking.subject()));
        let about_setting = PolicySubject {
            target: PolicyTarget::Setting(PolicySetting::StructuredOutputFallbackParsing),
            ..asking.subject()
        };
        assert!(setting_rule.applies_to(&about_setting));
        let capability_rule = rule(PolicyScope::Global, PolicyEffect::Allow, ResourceMatch::Any);
        assert!(!capability_rule.applies_to(&about_setting));
    }

    #[test]
    fn a_capability_matcher_keeps_the_wire_form_it_had_before_settings_existed() {
        // Every `policy.rule.created` already in a ledger carries
        // `{"capability", "resource"}`, and must decode unchanged.
        let legacy = serde_json::json!({
            "capability": "network.connect",
            "resource": { "kind": "ANY" }
        });
        let decoded: PolicyMatcher = serde_json::from_value(legacy.clone()).unwrap();
        assert!(matches!(decoded, PolicyMatcher::Capability { .. }));
        assert_eq!(serde_json::to_value(&decoded).unwrap(), legacy);

        let setting = PolicyMatcher::Setting {
            setting: PolicySetting::StructuredOutputFallbackParsing,
        };
        let wire = serde_json::to_value(&setting).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({ "setting": "inference.structured_output.fallback_parsing" })
        );
        assert_eq!(
            serde_json::from_value::<PolicyMatcher>(wire).unwrap(),
            setting
        );
    }

    #[test]
    fn an_unscoped_request_collects_no_rule_not_even_an_any_matcher() {
        // `ResourceMatch::Any` must not turn a request that names nothing into
        // one that matched an ALLOW, or the host would mint a grant over
        // `ResourceScope::Nothing` on its strength.
        let asking = Asking::new();
        let nothing = ResourceScope::Nothing;
        let unscoped = PolicySubject {
            target: PolicyTarget::Capability {
                capability: &asking.capability,
                resource_scope: &nothing,
            },
            ..asking.subject()
        };
        for effect in [
            PolicyEffect::Allow,
            PolicyEffect::Deny,
            PolicyEffect::RequireApproval,
        ] {
            assert!(!rule(PolicyScope::Global, effect, ResourceMatch::Any).applies_to(&unscoped));
        }
    }

    // A person's standing rule on a wildcard on a public suffix, stored before
    // the parser refused one, is judged unreadable rather than as a match. An
    // allow on it applies to nothing, so it mints nothing, for a host beneath
    // the suffix or anywhere else; a restriction on it applies to every request
    // for its capability, since a restriction that lapsed when its scope could
    // not be read would widen what is allowed. A rule on a wildcard one label
    // further down applies as before.
    #[test]
    fn a_rule_on_a_public_suffix_is_judged_unreadable_and_never_allows() {
        let stored: ResourceScope = serde_json::from_value(serde_json::json!({
            "kind": "NETWORK",
            "destinations": [
                { "kind": "HOST_SUFFIX", "suffix": "github.io", "port": 443 },
                { "kind": "HOST", "host": "crates.io", "port": 443 },
            ],
        }))
        .unwrap();
        assert_eq!(
            stored
                .public_suffix_wildcard()
                .map(crate::egress::HostName::as_str),
            Some("github.io")
        );
        let mut asking = Asking::new();
        for asked in ["example.github.io:443", "crates.io:443"] {
            asking.resource_scope = ResourceScope::Network {
                destinations: vec![asked.parse().unwrap()],
            };
            let on = |effect| {
                rule(
                    PolicyScope::Global,
                    effect,
                    ResourceMatch::Scope {
                        resource_scope: stored.clone(),
                    },
                )
            };
            assert!(
                !on(PolicyEffect::Allow).applies_to(&asking.subject()),
                "{asked}"
            );
            assert!(
                on(PolicyEffect::Deny).applies_to(&asking.subject()),
                "{asked}"
            );
            assert!(
                on(PolicyEffect::RequireApproval).applies_to(&asking.subject()),
                "{asked}"
            );
        }
        let narrower = rule(
            PolicyScope::Global,
            PolicyEffect::Allow,
            ResourceMatch::Scope {
                resource_scope: ResourceScope::Network {
                    destinations: vec!["*.example.github.io:443".parse().unwrap()],
                },
            },
        );
        asking.resource_scope = ResourceScope::Network {
            destinations: vec!["api.example.github.io:443".parse().unwrap()],
        };
        assert!(narrower.applies_to(&asking.subject()));
        // A rule about another capability is silent, unreadable or not.
        let listen: Capability = "network.listen".parse().unwrap();
        let other = PolicySubject {
            target: PolicyTarget::Capability {
                capability: &listen,
                resource_scope: &asking.resource_scope,
            },
            ..asking.subject()
        };
        let deny = rule(
            PolicyScope::Global,
            PolicyEffect::Deny,
            ResourceMatch::Scope {
                resource_scope: stored,
            },
        );
        assert!(!deny.applies_to(&other));
    }

    #[test]
    fn a_matcher_scoped_to_nothing_matches_nothing() {
        let asking = Asking::new();
        let half_built = rule(
            PolicyScope::Global,
            PolicyEffect::Allow,
            ResourceMatch::Scope {
                resource_scope: ResourceScope::Nothing,
            },
        );
        assert!(!half_built.applies_to(&asking.subject()));
    }

    #[test]
    fn a_rule_scoped_to_another_task_does_not_bind_this_one() {
        let asking = Asking::new();
        for effect in [
            PolicyEffect::Allow,
            PolicyEffect::Deny,
            PolicyEffect::RequireApproval,
        ] {
            let elsewhere = rule(
                PolicyScope::Task {
                    task_id: TaskId::generate(),
                },
                effect,
                ResourceMatch::Any,
            );
            assert!(!elsewhere.applies_to(&asking.subject()), "{effect:?}");
            let here = rule(
                PolicyScope::Task {
                    task_id: asking.task_id,
                },
                effect,
                ResourceMatch::Any,
            );
            assert!(here.applies_to(&asking.subject()), "{effect:?}");
        }
    }

    #[test]
    fn a_restriction_cannot_be_escaped_by_omitting_the_instance_it_names() {
        // Fail closed: a default that cannot evaluate policy denies. A session
        // override that denies, asked about by a caller that did not say which
        // session it is in, still binds; an ALLOW in the same position does
        // not, because authority nobody can show belongs here is not authority.
        let asking = Asking::new();
        let scope = PolicyScope::Session {
            session_id: SessionId::generate(),
        };
        let subject = asking.subject();
        assert_eq!(subject.session_id, None);
        assert!(rule(scope, PolicyEffect::Deny, ResourceMatch::Any).applies_to(&subject));
        assert!(
            rule(scope, PolicyEffect::RequireApproval, ResourceMatch::Any).applies_to(&subject)
        );
        assert!(!rule(scope, PolicyEffect::Allow, ResourceMatch::Any).applies_to(&subject));
    }

    #[test]
    fn a_principal_scoped_rule_binds_only_that_principal() {
        let asking = Asking::new();
        let mine = rule(
            PolicyScope::Principal {
                principal_id: asking.principal_id,
            },
            PolicyEffect::Allow,
            ResourceMatch::Any,
        );
        let theirs = rule(
            PolicyScope::Principal {
                principal_id: PrincipalId::generate(),
            },
            PolicyEffect::Allow,
            ResourceMatch::Any,
        );
        assert!(mine.applies_to(&asking.subject()));
        assert!(!theirs.applies_to(&asking.subject()));
    }

    #[test]
    fn an_untrusted_rule_still_applies_so_its_discounting_can_be_explained() {
        // `trusted` is origin trust recorded at load, and is applied in the
        // merge.
        // If applying a rule consulted trust, explain could never say "matched
        // and was discounted".
        let asking = Asking::new();
        let mut untrusted = rule(PolicyScope::Global, PolicyEffect::Allow, ResourceMatch::Any);
        untrusted.trusted = false;
        untrusted.source = PolicyLayer::Workspace;
        assert!(untrusted.applies_to(&asking.subject()));
    }

    #[test]
    fn a_policy_rule_round_trips_through_its_documented_spelling() {
        let original = rule(
            PolicyScope::Workspace {
                workspace_id: WorkspaceId::generate(),
            },
            PolicyEffect::RequireApproval,
            ResourceMatch::Any,
        );
        let json = serde_json::to_value(&original).expect("serializes");
        assert_eq!(json["scope"]["kind"], "WORKSPACE");
        assert_eq!(json["effect"], "REQUIRE_APPROVAL");
        assert_eq!(json["source"], "USER");
        assert_eq!(json["matcher"]["resource"]["kind"], "ANY");
        let back: PolicyRule = serde_json::from_value(json).expect("round trips");
        assert_eq!(back, original);

        let global = serde_json::to_value(PolicyScope::Global).expect("serializes");
        assert_eq!(global, serde_json::json!({ "kind": "GLOBAL" }));
    }

    #[test]
    fn the_approval_vocabularies_keep_their_documented_spelling() {
        // Durable vocabularies are converted at the boundary, so the
        // SCREAMING_SNAKE_CASE spelling is part of the record rather than a
        // serde default nobody chose.
        let json = serde_json::to_string(&ApprovalStatus::Cancelled).expect("serializes");
        assert_eq!(json, "\"CANCELLED\"");
        let back: ApprovalStatus = serde_json::from_str(&json).expect("round trips");
        assert_eq!(back, ApprovalStatus::Cancelled);

        let json = serde_json::to_string(&PolicyLayer::CompiledSafety).expect("serializes");
        assert_eq!(json, "\"COMPILED_SAFETY\"");
    }

    // An integration covers itself and each of its tools, a tool itself only,
    // and nothing covers across integrations or scope kinds; a rule's matcher
    // and a grant agree, since both ask the same question.
    #[test]
    fn an_integration_covers_its_tools_and_a_tool_only_itself() {
        let github = crate::ids::ExtensionId::generate();
        let other = crate::ids::ExtensionId::generate();
        let at = |id, tool: Option<&str>| ResourceScope::Integration {
            integration_id: id,
            item: tool.map(|t| IntegrationItem::Tool(t.to_owned())),
        };
        assert!(at(github, None).contains(&at(github, None)));
        assert!(at(github, None).contains(&at(github, Some("a"))));
        assert!(at(github, Some("a")).contains(&at(github, Some("a"))));
        assert!(!at(github, Some("a")).contains(&at(github, Some("b"))));
        assert!(!at(github, Some("a")).contains(&at(github, None)));
        assert!(!at(github, None).contains(&at(other, Some("a"))));
        let workspace = ResourceScope::Workspace {
            workspace_id: WorkspaceId::generate(),
        };
        assert!(!workspace.contains(&at(github, None)));
        assert!(!at(github, None).contains(&workspace));
        assert!(!ResourceScope::Nothing.contains(&ResourceScope::Nothing));
        let server = ResourceMatch::Scope {
            resource_scope: at(github, None),
        };
        assert!(server.covers(&at(github, Some("a"))));
        assert!(!server.covers(&ResourceScope::Nothing));
    }

    // The integration scope's member is an item, a tool, a resource or a
    // prompt; the integration covers each, and an item covers itself alone,
    // never an item of another kind that shares its name.
    #[test]
    fn an_integration_item_covers_itself_alone_and_never_another_kind() {
        let github = crate::ids::ExtensionId::generate();
        let whole = ResourceScope::integration(github);
        let tool = ResourceScope::integration_item(github, IntegrationItem::Tool("issues".into()));
        let resource =
            ResourceScope::integration_item(github, IntegrationItem::Resource("issues".into()));
        let prompt =
            ResourceScope::integration_item(github, IntegrationItem::Prompt("issues".into()));
        for item in [&tool, &resource, &prompt] {
            assert!(whole.contains(item));
            assert!(item.contains(item));
            assert!(!item.contains(&whole));
        }
        assert!(!tool.contains(&resource));
        assert!(!resource.contains(&prompt));
        assert!(!prompt.contains(&tool));
        let other = ResourceScope::integration_item(
            crate::ids::ExtensionId::generate(),
            IntegrationItem::Resource("issues".into()),
        );
        assert!(!whole.contains(&other));
    }

    // A scope is stored with its item beside the integration, so a tool's scope
    // recorded before resources and prompts could be named, `tool` set or
    // null, reads back as the same scope and is written back byte for byte the
    // same but for the null; a stored scope naming two items is refused, never
    // read as the whole integration, which would widen it.
    #[test]
    fn an_integration_scope_reads_its_stored_form_and_refuses_two_items() {
        let github = crate::ids::ExtensionId::generate();
        let older = serde_json::json!({
            "kind": "INTEGRATION", "integration_id": github, "tool": "create_issue",
        });
        let read: ResourceScope = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(
            read,
            ResourceScope::integration_item(github, IntegrationItem::Tool("create_issue".into()))
        );
        assert_eq!(serde_json::to_value(&read).unwrap(), older);
        let whole: ResourceScope = serde_json::from_value(serde_json::json!({
            "kind": "INTEGRATION", "integration_id": github, "tool": null,
        }))
        .unwrap();
        assert_eq!(whole, ResourceScope::integration(github));
        assert_eq!(
            serde_json::to_value(&whole).unwrap(),
            serde_json::json!({"kind": "INTEGRATION", "integration_id": github})
        );
        let resource =
            ResourceScope::integration_item(github, IntegrationItem::Resource("file:///a".into()));
        let wire = serde_json::to_value(&resource).unwrap();
        assert_eq!(wire["resource"], "file:///a");
        assert!(wire.get("tool").is_none(), "{wire}");
        assert_eq!(
            serde_json::from_value::<ResourceScope>(wire).unwrap(),
            resource
        );
        let prompt =
            ResourceScope::integration_item(github, IntegrationItem::Prompt("triage".into()));
        assert_eq!(
            serde_json::from_value::<ResourceScope>(serde_json::to_value(&prompt).unwrap())
                .unwrap(),
            prompt
        );
        let two = serde_json::json!({
            "kind": "INTEGRATION", "integration_id": github,
            "tool": "create_issue", "prompt": "triage",
        });
        assert!(serde_json::from_value::<ResourceScope>(two).is_err());
    }

    // A network scope covers a request only when every destination asked for
    // lies within one granted, on its own port; a narrower request is covered
    // and a wider one never is, so a grant attenuates and never widens. A
    // request naming no destination asks for nothing and is covered by nothing.
    #[test]
    fn a_network_scope_covers_only_destinations_within_it() {
        let at = |texts: &[&str]| ResourceScope::Network {
            destinations: texts.iter().map(|t| t.parse().unwrap()).collect(),
        };
        let granted = at(&["*.crates.io:443", "crates.io:443"]);
        assert!(granted.contains(&at(&["crates.io:443"])));
        assert!(granted.contains(&at(&["static.crates.io:443", "crates.io:443"])));
        assert!(!granted.contains(&at(&["crates.io:443", "pypi.org:443"])));
        assert!(!granted.contains(&at(&["crates.io:80"])));
        assert!(!granted.contains(&at(&[])));
        assert!(!at(&[]).contains(&at(&["crates.io:443"])));
        assert!(!at(&["crates.io:443"]).contains(&at(&["*.crates.io:443"])));
        let workspace = ResourceScope::Workspace {
            workspace_id: WorkspaceId::generate(),
        };
        assert!(!granted.contains(&workspace));
        assert!(!workspace.contains(&granted));
    }

    // A grant's scope naming a wildcard on a public suffix, stored before the
    // parser refused one, is judged unreadable as a whole: it covers nothing,
    // not a host beneath the suffix nor another destination it names, and a
    // request naming one is covered by nothing.
    #[test]
    fn a_network_scope_naming_a_public_suffix_wildcard_covers_nothing() {
        let stored: ResourceScope = serde_json::from_value(serde_json::json!({
            "kind": "NETWORK",
            "destinations": [
                { "kind": "HOST_SUFFIX", "suffix": "github.io", "port": 443 },
                { "kind": "HOST", "host": "crates.io", "port": 443 },
            ],
        }))
        .unwrap();
        let at = |texts: &[&str]| ResourceScope::Network {
            destinations: texts.iter().map(|t| t.parse().unwrap()).collect(),
        };
        assert!(!stored.contains(&at(&["example.github.io:443"])));
        assert!(!stored.contains(&at(&["crates.io:443"])));
        assert!(!stored.contains(&stored));
        let wide = at(&["*.amazonaws.com:443"]);
        assert_eq!(wide.public_suffix_wildcard(), None);
        let asked: ResourceScope = serde_json::from_value(serde_json::json!({
            "kind": "NETWORK",
            "destinations": [{ "kind": "HOST_SUFFIX", "suffix": "s3.amazonaws.com", "port": 443 }],
        }))
        .unwrap();
        assert!(!wide.contains(&asked));
        assert!(
            ResourceMatch::Any.covers(&asked),
            "Any is the broker's to refuse first"
        );
        assert!(at(&["crates.io:443"]).contains(&at(&["crates.io:443"])));
        assert_eq!(ResourceScope::Nothing.public_suffix_wildcard(), None);
    }

    // A credential scope names one binding, and covers that binding alone; it
    // covers no network destination, and no network scope covers it.
    #[test]
    fn a_credential_scope_covers_its_own_binding_alone() {
        let one = crate::ids::CredentialBindingId::generate();
        let other = crate::ids::CredentialBindingId::generate();
        let at = |binding_id| ResourceScope::Credential { binding_id };
        assert!(at(one).contains(&at(one)));
        assert!(!at(one).contains(&at(other)));
        let network = ResourceScope::Network {
            destinations: vec!["crates.io:443".parse().unwrap()],
        };
        assert!(!at(one).contains(&network));
        assert!(!network.contains(&at(one)));
        let json = serde_json::to_value(at(one)).unwrap();
        assert_eq!(json["kind"], "CREDENTIAL");
        let json = serde_json::to_value(network).unwrap();
        assert_eq!(json["kind"], "NETWORK");
    }

    // `workspace.protected_path_write` names the path it writes. A path covers
    // itself and what lies below it, component by component; its workspace
    // covers it; it covers neither its workspace, nor a sibling whose name it
    // prefixes, nor another workspace's path.
    #[test]
    fn a_workspace_path_scope_covers_its_path_and_below_and_its_workspace_covers_it() {
        let one = WorkspaceId::generate();
        let other = WorkspaceId::generate();
        let at =
            |workspace_id, path: &str| ResourceScope::workspace_path(workspace_id, path).unwrap();
        let workspace = ResourceScope::Workspace { workspace_id: one };
        assert!(at(one, ".github").contains(&at(one, ".github")));
        assert!(at(one, ".github").contains(&at(one, ".github/workflows/ci.yml")));
        assert!(!at(one, ".github").contains(&at(one, ".githubx")));
        assert!(!at(one, ".github/workflows").contains(&at(one, ".github")));
        assert!(!at(one, "a").contains(&at(other, "a")));
        assert!(workspace.contains(&at(one, "a/b")));
        assert!(!workspace.contains(&at(other, "a/b")));
        assert!(!at(one, "a").contains(&workspace));
        for malformed in ["", "/etc", "a//b", "a/./b", "a/../b", "a/\0"] {
            assert!(
                ResourceScope::workspace_path(one, malformed).is_none(),
                "{malformed:?}"
            );
        }
        let json = serde_json::to_value(at(one, "a/b")).unwrap();
        assert_eq!(json["kind"], "WORKSPACE_PATH");
        assert_eq!(json["path"], "a/b");
    }
}
