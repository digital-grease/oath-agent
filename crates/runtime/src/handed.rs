//! What a delegation hands a child of its parent's extensions.
//!
//! A child has no catalog and no discovery tools. It may use the
//! declarative skills, MCP tools and executable skill exports its
//! delegation names in its `ContextSpec`, each one that takes part in the
//! session now, each derived from a grant its parent holds and may delegate,
//! narrowed to exactly that item, and within its profile's ceiling. A handed
//! skill is activated in the child from its first call, recorded as
//! `skill.activated` for its task, and a handed tool is offered to it as if it
//! had selected it; both commit with its admission.
//!
//! What is never handed: a local MCP server whose configuration mounts a
//! workspace, since it sees the person's folder and not the child's view; a
//! remote agent, which is the root's to send; the catalog; and Python, which no
//! child runs. An MCP resource is not named in a delegation: its content
//! reaches a child as the artifacts its parent's read stored, offered in the
//! delegation's `artifacts`.

use oath_core::agent::CapabilityCeiling;
use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, DenialReason, GrantConstraints, GrantLifetime,
    IntegrationItem, ResourceScope,
};
use oath_core::event::{DomainEvent, NewEvent, SkillActivated, StreamRef};
use oath_core::extension::{
    ExtensionIdentity, IntegrationSelection, IntegrationTransport, SkillActivation,
    WorkspaceRequest,
};
use oath_core::ids::{AgentId, ExtensionId, TaskId};
use oath_core::task::ContextSpec;
use oath_core::time::Timestamp;
use oath_execution::capability::integration::{
    mcp_capability, skill_invoke_capability, skill_read_capability,
};
use oath_execution::delegation::{Delegate, derive_child_grant};
use oath_execution::{CapabilityError, ChildGrantRequest};
use oath_extensions::FoundKind;
use oath_store::StateMutation;

use crate::extensions::ExtensionHost;

/// One item a delegation hands a child, resolved against what takes part
/// in the session now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedItem {
    /// How the delegation named it: a skill's name, or a tool's local name.
    pub name: String,
    /// The capability it is used under.
    pub capability: Capability,
    /// Exactly what the child's grant of it covers.
    pub scope: ResourceScope,
    /// What it is.
    pub kind: HandedKind,
}

/// What kind of item a [`HandedItem`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandedKind {
    /// A declarative skill, activated in the child from its first call.
    Skill {
        /// Its extension.
        extension_id: ExtensionId,
        /// Its identity, at the digest found now.
        identity: ExtensionIdentity,
    },
    /// An MCP tool or an executable skill's export, offered to the child
    /// as if it had selected it.
    Tool {
        /// Its integration's or skill's extension.
        extension_id: ExtensionId,
    },
}

fn refused(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::InvalidArguments {
        detail: detail.into(),
    }
}

/// Resolve what `spec` hands against `host`'s extensions taking part now:
/// its shape first ([`ContextSpec::validate_handed`], at most the harness
/// policy's `max_selected_tools` tools), then each item.
///
/// # Errors
///
/// [`CapabilityError::InvalidArguments`] naming the first item that is not
/// one a child may be handed, and why.
pub fn resolve(
    host: Option<&ExtensionHost>,
    spec: &ContextSpec,
) -> Result<Vec<HandedItem>, CapabilityError> {
    if spec.skills.is_empty() && spec.tools.is_empty() {
        return Ok(Vec::new());
    }
    let host = host.ok_or_else(|| {
        refused("this host reads no skills or integrations, so a delegation hands none")
    })?;
    let most = host.tool_policy().max_selected_tools as usize;
    spec.validate_handed(most).map_err(|error| {
        refused(format!(
            "{error} (at most {} skills and {most} tools, each named once)",
            oath_core::task::MAX_HANDED_SKILLS
        ))
    })?;
    let mut items = Vec::new();
    let taking_part = host
        .taking_part()
        .map_err(|e| refused(format!("the extensions taking part could not be read: {e}")))?;
    for name in &spec.skills {
        let found = taking_part
            .iter()
            .find_map(|(found, record)| match &found.kind {
                FoundKind::Skill(skill)
                    if skill.manifest.is_none() && skill.identity.name == *name =>
                {
                    Some((record.id, skill.identity.clone()))
                }
                _ => None,
            });
        let Some((extension_id, identity)) = found else {
            return Err(refused(format!(
                "no declarative skill named `{name}` takes part in this session, so it cannot be \
                 handed"
            )));
        };
        items.push(HandedItem {
            name: name.clone(),
            capability: skill_read_capability(),
            scope: ResourceScope::integration(extension_id),
            kind: HandedKind::Skill {
                extension_id,
                identity,
            },
        });
    }
    for name in &spec.tools {
        if name.starts_with("skill.") {
            let (installed, export) = host.offering_export(name).map_err(|_| {
                refused(format!(
                    "no installed executable skill taking part in this session exports `{name}`, \
                     so it cannot be handed"
                ))
            })?;
            // Each invocation of a skill that declares network or secrets
            // asks for its runner's own grants, which a child never asks
            // for: never handed.
            if installed
                .skill
                .manifest
                .as_ref()
                .is_some_and(|manifest| !manifest.declared.is_empty())
            {
                return Err(refused(format!(
                    "{}, so it is never handed to a child",
                    crate::skills::child_invocation_refused(name)
                )));
            }
            items.push(HandedItem {
                name: name.clone(),
                capability: skill_invoke_capability(),
                scope: ResourceScope::integration_item(
                    installed.extension.id,
                    IntegrationItem::Tool(export.name.clone()),
                ),
                kind: HandedKind::Tool {
                    extension_id: installed.extension.id,
                },
            });
            continue;
        }
        let (_, integration, config, tool) = host.offering(name).map_err(|e| {
            refused(format!(
                "`{name}` is not a tool of an integration taking part in this session, so it \
                 cannot be handed: {e}"
            ))
        })?;
        // A local server that mounts a workspace sees the person's folder,
        // never the child's view.
        if config.transport == IntegrationTransport::Stdio
            && config.workspace != WorkspaceRequest::None
        {
            return Err(refused(format!(
                "`{name}` is a tool of the local server `{integration}`, whose configuration \
                 mounts the session's workspace: it sees your folder, not a child's view, so it \
                 is never handed to a child"
            )));
        }
        items.push(HandedItem {
            name: name.clone(),
            capability: mcp_capability(tool.classification),
            scope: ResourceScope::integration_item(
                tool.extension_id,
                IntegrationItem::Tool(tool.remote_name.clone()),
            ),
            kind: HandedKind::Tool {
                extension_id: tool.extension_id,
            },
        });
    }
    Ok(items)
}

/// The grants `delegate` is given for what its delegation hands it: each
/// derived from one of `held`, those its delegator holds of the item's
/// capability and may pass on, narrowed to exactly that item, within `ceiling`.
/// Every item named must be derivable: one that is not refuses the delegation,
/// saying which and why. `called` is what it is given to, in a refusal.
pub(crate) fn derive(
    items: &[HandedItem],
    held: &[CapabilityGrant],
    delegate: Delegate,
    ceiling: &CapabilityCeiling,
    called: &str,
    writer: &oath_store::EventWriter,
    now: Timestamp,
) -> Result<Vec<CapabilityGrant>, CapabilityError> {
    let to = match delegate {
        Delegate::Child(child) => format!("child {child}"),
        Delegate::Program {
            program_task_id, ..
        } => format!("agent program's task {program_task_id}"),
    };
    let mut grants = Vec::new();
    for item in items {
        let parents: Vec<&CapabilityGrant> = held
            .iter()
            .filter(|g| g.capability == item.capability)
            .collect();
        let Some(parent) = parents
            .iter()
            .find(|g| g.delegation_policy.allowed)
            .or_else(|| parents.first())
        else {
            return Err(refused(format!(
                "`{}` cannot be handed: it is used under `{}`, which this agent does not hold, so \
                 it cannot be delegated",
                item.name, item.capability
            )));
        };
        let request = ChildGrantRequest {
            delegate,
            capability: item.capability.clone(),
            resource_scope: item.scope.clone(),
            view: None,
            lifetime: GrantLifetime::Task,
            constraints: GrantConstraints::default(),
            expires_at: None,
            delegation: DelegationPolicy::default(),
            reason: format!("handed to {to}: {}", item.name),
        };
        match derive_child_grant(parent, &request, ceiling, writer.ids().next(), now) {
            Ok(grant) => grants.push(grant),
            Err(DenialReason::AboveProfileCeiling) => {
                return Err(refused(format!(
                    "`{}` cannot be handed to `{called}`: it is used under `{}`, which its \
                     ceiling does not hold; an explorer and a verifier are handed read tools and \
                     skills alone",
                    item.name, item.capability
                )));
            }
            Err(reason) => {
                return Err(refused(format!(
                    "`{}` cannot be handed: `{}` cannot be delegated: {reason}",
                    item.name, item.capability
                )));
            }
        }
    }
    Ok(grants)
}

/// What a child's admission commits for what it was handed, beside its
/// task's `task.created`: each handed skill's `skill.activated` for its task
/// with the activation, and each handed tool's selection, returned apart so the
/// selections follow the child's own record.
#[must_use]
pub fn admission(
    items: &[HandedItem],
    child: AgentId,
    task: TaskId,
    now: Timestamp,
    event: impl Fn(StreamRef, DomainEvent) -> NewEvent,
) -> (Vec<(NewEvent, Vec<StateMutation>)>, Vec<StateMutation>) {
    let mut activations = Vec::new();
    let mut selections = Vec::new();
    for item in items {
        match &item.kind {
            HandedKind::Skill {
                extension_id,
                identity,
            } => activations.push((
                event(
                    StreamRef::agent(child),
                    DomainEvent::SkillActivated(SkillActivated {
                        extension_id: *extension_id,
                        identity: identity.clone(),
                        agent_id: child,
                        task_id: task,
                    }),
                ),
                vec![StateMutation::InsertSkillActivation(Box::new(
                    SkillActivation {
                        agent_id: child,
                        task_id: task,
                        extension_id: *extension_id,
                        digest: identity.digest.clone(),
                        reference: None,
                        activated_at: now,
                    },
                ))],
            )),
            HandedKind::Tool { extension_id } => {
                selections.push(StateMutation::RecordIntegrationSelection(Box::new(
                    IntegrationSelection {
                        agent_id: child,
                        task_id: task,
                        extension_id: *extension_id,
                        local_name: item.name.clone(),
                        selected_at: now,
                        last_used_at: now,
                    },
                )));
            }
        }
    }
    (activations, selections)
}

/// `skills.activate` as a child is offered it, when it was handed a
/// skill: a handed skill's files, never another skill.
#[must_use]
pub fn activate_descriptor() -> oath_inference::contract::ToolDescriptor {
    oath_inference::contract::ToolDescriptor {
        name: "skills.activate".into(),
        description: "Load a file under references/, templates/ or examples/ of a skill your \
                      delegation handed you, by the skill's name and the file's path: it is \
                      shown to you from your next call, for the rest of your task. The skills \
                      handed to you are already active; no other skill can be taken up."
            .into(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": ["skill", "reference"],
            "additionalProperties": false,
            "properties": {
                "skill": { "type": "string" },
                "reference": { "type": "string" }
            }
        }),
    }
}
