//! The catalog's and declarative skills' authority.
//!
//! `integration.catalog.read` lets an agent search the catalog and select a
//! tool; `integration.skill.read` lets it take up a declarative skill and
//! load its files. Both are scoped to the session's workspace, as every root
//! grant is. Calling a selected MCP tool is `integration.mcp.read` or
//! `integration.mcp.write`, decided per integration and tool where the call
//! is made; invoking an executable skill is `integration.skill.invoke`; and
//! delegating a task to a remote agent, or answering one it delegated, is
//! `integration.a2a.delegate`, decided per remote agent; and giving a task to
//! an agent program is `integration.program.delegate`, decided per program.

use std::sync::Arc;

use oath_core::capability::Capability;

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::error::CapabilityResult;

/// The capability that searches the catalog and selects from it.
#[must_use]
pub fn catalog_read_capability() -> Capability {
    "integration.catalog.read"
        .parse()
        .expect("integration.catalog.read is a valid capability")
}

/// The capability that takes up a declarative skill.
#[must_use]
pub fn skill_read_capability() -> Capability {
    "integration.skill.read"
        .parse()
        .expect("integration.skill.read is a valid capability")
}

/// The capability that invokes an executable skill's export.
#[must_use]
pub fn skill_invoke_capability() -> Capability {
    "integration.skill.invoke"
        .parse()
        .expect("integration.skill.invoke is a valid capability")
}

/// The capability that sends a task, or an answer, to a remote agent.
#[must_use]
pub fn remote_delegation_capability() -> Capability {
    "integration.a2a.delegate"
        .parse()
        .expect("integration.a2a.delegate is a valid capability")
}

/// The capability that gives a task to an agent program this host runs.
#[must_use]
pub fn program_delegation_capability() -> Capability {
    "integration.program.delegate"
        .parse()
        .expect("integration.program.delegate is a valid capability")
}

/// The capability an agent program searches the web itself under.
#[must_use]
pub fn program_search_capability() -> Capability {
    "integration.program.search"
        .parse()
        .expect("integration.program.search is a valid capability")
}

/// Deciding the catalog's and skills' authority, behind the broker.
pub trait IntegrationCapability: Send + Sync + std::fmt::Debug {
    /// Authorize searching the catalog or selecting a tool from it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_catalog_read(
        &self,
        context: &CapabilityContext,
    ) -> CapabilityResult<Authorization>;

    /// Authorize taking up a declarative skill or loading one of its files.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_skill_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Authorize invoking an executable skill's export. What the skill may do
    /// once running is the intersection minted for its invocation, never this.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_skill_invoke(
        &self,
        context: &CapabilityContext,
    ) -> CapabilityResult<Authorization>;

    /// Authorize a delegated agent's taking up, or loading a file of, the
    /// declarative skill `skill_id` its delegation handed it: under
    /// `integration.skill.read` over that skill alone, where a root's is
    /// over its session's workspace.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_skill_read_item(
        &self,
        context: &CapabilityContext,
        skill_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization>;

    /// Authorize a delegated agent's invocation of `export` of the
    /// executable skill `skill_id` its delegation handed it: under
    /// `integration.skill.invoke` over that export alone.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_skill_invoke_item(
        &self,
        context: &CapabilityContext,
        skill_id: oath_core::ids::ExtensionId,
        export: &str,
    ) -> CapabilityResult<Authorization>;

    /// Authorize calling `tool` of `integration_id`: `integration.mcp.read`
    /// for a tool a person classified read, `integration.mcp.write`
    /// otherwise, over that integration and tool.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses, and
    /// [`crate::CapabilityError::ApprovalRequired`] naming the integration
    /// and tool when a person must answer first.
    fn authorize_mcp(
        &self,
        context: &CapabilityContext,
        classification: oath_core::extension::ToolClassification,
        integration_id: oath_core::ids::ExtensionId,
        tool: &str,
    ) -> CapabilityResult<Authorization>;

    /// Authorize reading `item` of `integration_id`, a resource by its URI,
    /// under `integration.mcp.read` over that item: asked about by the built-in
    /// rule as a read tool's call is, and waived by a person's standing answer
    /// for it.
    ///
    /// # Errors
    ///
    /// As [`Self::authorize_mcp`].
    fn authorize_mcp_read_item(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
        item: oath_core::capability::IntegrationItem,
    ) -> CapabilityResult<Authorization>;

    /// Authorize sending to the remote agent `integration_id`: a task it is
    /// delegated, or an answer to one of its questions, under
    /// `integration.a2a.delegate` over that integration.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses, and
    /// [`crate::CapabilityError::ApprovalRequired`] naming the integration
    /// when a person must answer first.
    fn authorize_remote_delegation(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization>;

    /// Authorize giving a task to the agent program `integration_id`, under
    /// `integration.program.delegate` over that integration: the program reads
    /// the whole of the view it is given and sends what it reads to its vendor,
    /// which is what is asked about.
    ///
    /// # Errors
    ///
    /// As [`Self::authorize_remote_delegation`].
    fn authorize_program_delegation(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization>;

    /// Authorize the agent program `integration_id` to search the web itself
    /// while it works on the task `context` names.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::Denied`] if authority refuses.
    fn authorize_program_search(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization>;

    /// Authorize the launch of `extension_id`'s process, a local MCP server
    /// or an executable skill's runner, holding what `declared` says, for
    /// the call `context` names ([`super::process::authorize_launch`]): joined
    /// to the call's own authorization, so its questions are asked before
    /// anything of the call is sent.
    ///
    /// Refused unless the host gave this capability what a launch needs, as
    /// a child agent's is not: a launch asking for nothing of its own is
    /// never asked for here.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CapabilityError::UnsupportedOperation`] where no
    /// launch may be authorized, and as
    /// [`super::process::authorize_launch`].
    fn authorize_launch(
        &self,
        context: &CapabilityContext,
        extension_id: oath_core::ids::ExtensionId,
        declared: &oath_core::extension::LaunchDeclaration,
    ) -> CapabilityResult<Authorization> {
        let _ = (context, extension_id, declared);
        Err(crate::CapabilityError::UnsupportedOperation {
            detail: "this agent launches no server or skill that declares network or secrets"
                .to_owned(),
        })
    }
}

/// The capability an MCP tool of `classification` is called under.
#[must_use]
pub fn mcp_capability(classification: oath_core::extension::ToolClassification) -> Capability {
    match classification {
        oath_core::extension::ToolClassification::Read => "integration.mcp.read",
        oath_core::extension::ToolClassification::Write => "integration.mcp.write",
    }
    .parse()
    .expect("the MCP capabilities are valid")
}

/// Refuse unless `authorization` covers calling a tool of `classification`.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_mcp(
    authorization: &Authorization,
    classification: oath_core::extension::ToolClassification,
) -> CapabilityResult<()> {
    authorization.require(&[mcp_capability(classification)])
}

/// Refuse unless `authorization` covers sending to a remote agent.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_remote_delegation(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[remote_delegation_capability()])
}

/// Refuse unless `authorization` covers giving a task to an agent program.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_program_delegation(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[program_delegation_capability()])
}

/// Refuse unless `authorization` covers the catalog: what the runtime checks
/// again before it searches or selects for an agent.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_catalog_read(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[catalog_read_capability()])
}

/// Refuse unless `authorization` covers taking up a skill.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_skill_read(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[skill_read_capability()])
}

/// Refuse unless `authorization` covers invoking a skill.
///
/// # Errors
///
/// Returns [`crate::CapabilityError::NotAuthorized`] when it does not.
pub fn require_skill_invoke(authorization: &Authorization) -> CapabilityResult<()> {
    authorization.require(&[skill_invoke_capability()])
}

/// The broker's decision, and nothing else: the catalog is the runtime's.
#[derive(Debug)]
pub struct BrokeredIntegration {
    broker: Arc<dyn CapabilityBroker>,
    /// What a launch's declaration is authorized with, a root agent's alone:
    /// where its references' bindings are found, and the supervisor whose
    /// identities its process is minted from.
    launches: Option<(
        Arc<dyn crate::process_secrets::ProcessSecrets>,
        Arc<crate::supervisor::ProcessSupervisor>,
    )>,
}

impl BrokeredIntegration {
    /// Deciding through `broker`, authorizing no launch of its own.
    #[must_use]
    pub fn new(broker: Arc<dyn CapabilityBroker>) -> Self {
        Self {
            broker,
            launches: None,
        }
    }

    /// The same, authorizing a launch's declaration, its references'
    /// bindings found by `secrets` and its process's identity minted by
    /// `supervisor`: a root agent's, as a root's processes alone name secret
    /// references.
    #[must_use]
    pub fn with_launches(
        mut self,
        secrets: Arc<dyn crate::process_secrets::ProcessSecrets>,
        supervisor: Arc<crate::supervisor::ProcessSupervisor>,
    ) -> Self {
        self.launches = Some((secrets, supervisor));
        self
    }
}

impl IntegrationCapability for BrokeredIntegration {
    fn authorize_catalog_read(
        &self,
        context: &CapabilityContext,
    ) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[catalog_read_capability()])
    }

    fn authorize_skill_read(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[skill_read_capability()])
    }

    fn authorize_skill_invoke(
        &self,
        context: &CapabilityContext,
    ) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[skill_invoke_capability()])
    }

    fn authorize_skill_read_item(
        &self,
        context: &CapabilityContext,
        skill_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &skill_read_capability(),
            oath_core::capability::ResourceScope::integration(skill_id),
        )
    }

    fn authorize_skill_invoke_item(
        &self,
        context: &CapabilityContext,
        skill_id: oath_core::ids::ExtensionId,
        export: &str,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &skill_invoke_capability(),
            oath_core::capability::ResourceScope::integration_item(
                skill_id,
                oath_core::capability::IntegrationItem::Tool(export.to_owned()),
            ),
        )
    }

    fn authorize_mcp(
        &self,
        context: &CapabilityContext,
        classification: oath_core::extension::ToolClassification,
        integration_id: oath_core::ids::ExtensionId,
        tool: &str,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &mcp_capability(classification),
            oath_core::capability::ResourceScope::integration_item(
                integration_id,
                oath_core::capability::IntegrationItem::Tool(tool.to_owned()),
            ),
        )
    }

    fn authorize_mcp_read_item(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
        item: oath_core::capability::IntegrationItem,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &mcp_capability(oath_core::extension::ToolClassification::Read),
            oath_core::capability::ResourceScope::integration_item(integration_id, item),
        )
    }

    fn authorize_remote_delegation(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &remote_delegation_capability(),
            oath_core::capability::ResourceScope::integration(integration_id),
        )
    }

    fn authorize_program_delegation(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &program_delegation_capability(),
            oath_core::capability::ResourceScope::integration(integration_id),
        )
    }

    fn authorize_program_search(
        &self,
        context: &CapabilityContext,
        integration_id: oath_core::ids::ExtensionId,
    ) -> CapabilityResult<Authorization> {
        context.authorize_scoped(
            self.broker.as_ref(),
            &program_search_capability(),
            oath_core::capability::ResourceScope::integration(integration_id),
        )
    }

    fn authorize_launch(
        &self,
        context: &CapabilityContext,
        extension_id: oath_core::ids::ExtensionId,
        declared: &oath_core::extension::LaunchDeclaration,
    ) -> CapabilityResult<Authorization> {
        let Some((secrets, supervisor)) = &self.launches else {
            return Err(crate::CapabilityError::UnsupportedOperation {
                detail: "this agent launches no server or skill that declares network or secrets"
                    .to_owned(),
            });
        };
        super::process::authorize_launch(
            context,
            self.broker.as_ref(),
            Some(secrets.as_ref()),
            supervisor.next_process_id(),
            extension_id,
            declared,
            supervisor.own_network(),
        )
    }
}
