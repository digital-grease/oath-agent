//! Extensions: declarative skills, executable skills and external
//! integrations (`extensions/60`).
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
}

/// One tool of an integration's catalog.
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
    /// Its input schema, as the server gave it.
    pub input_schema: serde_json::Value,
    /// The server's annotations: advisory, never a grant.
    pub annotations: serde_json::Value,
    /// How a person classified it.
    pub classification: ToolClassification,
    /// The catalog version it was last listed in.
    pub catalog_version: u64,
    /// Whether its server still lists it.
    pub available: bool,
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

/// An MCP tool's local name, `mcp.<integration>.<tool>`, or `None` when it
/// would be longer than [`MAX_LOCAL_NAME`].
#[must_use]
pub fn mcp_tool_name(integration: &str, tool: &str) -> Option<String> {
    let name = format!("mcp.{}.{}", name_segment(integration), name_segment(tool));
    (name.len() <= MAX_LOCAL_NAME).then_some(name)
}

/// An executable skill export's local name, `skill.<skill>.<export>`, or
/// `None` when it would be longer than [`MAX_LOCAL_NAME`].
#[must_use]
pub fn skill_tool_name(skill: &str, export: &str) -> Option<String> {
    let name = format!("skill.{}.{}", name_segment(skill), name_segment(export));
    (name.len() <= MAX_LOCAL_NAME).then_some(name)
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

    // The record's rules.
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
            mcp_tool_name("GitHub-Pro", "search.issues").as_deref(),
            Some("mcp.github_pro.search_issues")
        );
        assert_eq!(mcp_tool_name("a", &"t".repeat(80)), None);
        assert_eq!(
            skill_tool_name("release-audit", "audit").as_deref(),
            Some("skill.release_audit.audit")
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
        };
        assert_eq!(config.classify("get_issue"), ToolClassification::Read);
        assert_eq!(config.classify("create_issue"), ToolClassification::Write);
        assert!(config.offers("create_issue"));
        assert!(!config.offers("delete_repo"));
    }

    // The Agent Skills name rule.
    #[test]
    fn a_skill_name_follows_the_agent_skills_rule() {
        assert!(valid_skill_name("release-review"));
        for bad in ["", "Release", "-a", "a-", "a--b", "a_b", &"a".repeat(65)] {
            assert!(!valid_skill_name(bad), "{bad}");
        }
    }
}
