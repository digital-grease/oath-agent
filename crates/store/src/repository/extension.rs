//! The extension store.
//!
//! Owns `extensions`, `integrations`, `integration_tools`,
//! `integration_selections` and `skill_activations`, and
//! `integration_resources` and `integration_prompts`, listed with the tools and
//! replaced whole with each listing. They are one module because an
//! integration, its tools and an agent's selections of them are one aggregate:
//! an integration's catalog is replaced whole, and a selection is only ever
//! read beside the tool it names.
//!
//! An integration speaks MCP or A2A. The two share the table and are read as
//! different records: [`get_integration`] and [`find_integration`] return MCP
//! servers only, and [`get_remote_agent`] and [`remote_agents`] remote agents
//! only, so nothing that offers a tool can be handed an agent, or the reverse.
//!
//! None of these rows grants anything. An extension's status says whether a
//! person let it take part; what it may do is the broker's.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::artifact::ContentDigest;
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus, Integration,
    IntegrationPrompt, IntegrationResource, IntegrationSelection, IntegrationTool, SkillActivation,
};
use oath_core::ids::{AgentId, ArtifactId, ExtensionId, SessionId, TaskId, WorkspaceId};
use oath_core::program_agent::ProgramAgent;
use oath_core::remote_agent::{RemoteAgent, RemoteAgentCard};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, timestamp_from_sql, u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const EXTENSIONS: &str = "extensions";
const INTEGRATIONS: &str = "integrations";
const TOOLS: &str = "integration_tools";
const SELECTIONS: &str = "integration_selections";
const ACTIVATIONS: &str = "skill_activations";
const RESOURCES: &str = "integration_resources";
const PROMPTS: &str = "integration_prompts";

const EXTENSION_COLUMNS: &str = "id, class, publisher, name, version, digest, source, location, \
                                 workspace_id, status, enabled_digest, installed_identity, \
                                 created_at, updated_at, session_id";
const INTEGRATION_COLUMNS: &str =
    "extension_id, name, config, catalog_version, protocol_version, server_description, program";
const REMOTE_AGENT_COLUMNS: &str = "extension_id, name, config, catalog_version, \
                                    protocol_version, card_artifact_id, card_digest, card_name, \
                                    card_agent_version, card_description, card_endpoint, \
                                    card_tenant, card_streaming, card_fetched_at";
const TOOL_COLUMNS: &str = "extension_id, remote_name, local_name, description, input_schema, \
                            annotations, classification, catalog_version, available, \
                            definition_digest, accepted_digest, accepted_description, \
                            accepted_input_schema";
const SELECTION_COLUMNS: &str =
    "agent_id, task_id, extension_id, local_name, selected_at, last_used_at";
const ACTIVATION_COLUMNS: &str = "agent_id, task_id, extension_id, digest, reference, activated_at";
const RESOURCE_COLUMNS: &str = "extension_id, uri, template, name, title, description, media_type, \
                                catalog_version";
const PROMPT_COLUMNS: &str = "extension_id, name, title, description, arguments, catalog_version";

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/// Record an extension, or what was found again at its source and location.
/// Commits with `extension.installed`, `extension.enabled` or
/// `extension.disabled`.
///
/// One source and location has one record: a second id for the same place is
/// refused, and so is a record that moves an existing id to another place.
/// `created_at` keeps its first value.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a record the domain refuses,
/// [`StoreError::AlreadyExists`] for a second record of one place,
/// [`StoreError::InvalidTransition`] for a record that moves, and
/// [`StoreError::MissingReference`] for an unknown project root.
pub(crate) fn record(tx: &Transaction<'_>, extension: &Extension) -> StoreResult<()> {
    extension.validate()?;
    let id = extension.id.to_string();
    let changed = tx
        .execute(
            &format!(
                "INSERT INTO extensions ({EXTENSION_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(id) DO UPDATE SET
                    class = excluded.class, publisher = excluded.publisher,
                    name = excluded.name, version = excluded.version,
                    digest = excluded.digest, status = excluded.status,
                    enabled_digest = excluded.enabled_digest,
                    installed_identity = excluded.installed_identity,
                    updated_at = excluded.updated_at
                 WHERE extensions.source = excluded.source
                   AND extensions.location = excluded.location
                   AND extensions.workspace_id IS excluded.workspace_id
                   AND extensions.session_id IS excluded.session_id"
            ),
            params![
                &id,
                enum_to_sql(&extension.identity.class)?,
                extension.identity.publisher,
                extension.identity.name,
                extension.identity.version,
                extension.identity.digest.to_string(),
                enum_to_sql(&extension.source)?,
                extension.location,
                extension.workspace_id.map(|w| w.to_string()),
                enum_to_sql(&extension.status)?,
                extension.enabled_digest.as_ref().map(ToString::to_string),
                extension
                    .installed_identity
                    .as_ref()
                    .map(|i| json_to_sql(EXTENSIONS, "installed_identity", i))
                    .transpose()?,
                extension.created_at.to_rfc3339(),
                extension.updated_at.to_rfc3339(),
                extension.session_id.map(|s| s.to_string()),
            ],
        )
        .map_err(|e| classify_insert_error("extension", id.clone(), e))?;
    if changed == 1 {
        return Ok(());
    }
    Err(StoreError::InvalidTransition {
        entity: "extension",
        id,
        actual: "recorded at another source or location".into(),
        target: "the same source and location",
    })
}

/// Record an integration's configuration as read, keeping its catalog
/// version, protocol revision and server description. Commits with the
/// `extension.installed` of its extension.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for an unknown extension,
/// [`StoreError::AlreadyExists`] for a name another integration has, and
/// [`StoreError::Domain`] when the extension is not an integration.
pub(crate) fn record_integration(
    tx: &Transaction<'_>,
    integration: &Integration,
) -> StoreResult<()> {
    let id = integration.extension_id.to_string();
    an_integration(tx, &id)?;
    // A configuration that changed protocol leaves nothing of the other
    // behind: a remote agent's card, or an MCP server's tools.
    tx.execute(
        "UPDATE integrations SET protocol = 'MCP', catalog_version = 0, protocol_version = NULL,
            card_artifact_id = NULL, card_digest = NULL, card_name = NULL,
            card_agent_version = NULL, card_description = NULL, card_endpoint = NULL,
            card_tenant = NULL, card_streaming = NULL, card_fetched_at = NULL
         WHERE extension_id = ?1 AND protocol <> 'MCP'",
        [&id],
    )?;
    tx.execute(
        &format!(
            "INSERT INTO integrations ({INTEGRATION_COLUMNS}, protocol)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'MCP')
             ON CONFLICT(extension_id) DO UPDATE SET
                name = excluded.name, config = excluded.config, program = excluded.program"
        ),
        params![
            &id,
            integration.name,
            json_to_sql(INTEGRATIONS, "config", &integration.config)?,
            u64_to_sql(INTEGRATIONS, "catalog_version", integration.catalog_version)?,
            integration.protocol_version,
            integration.server_description,
            // A project's server's program, as discovery found it; none for any
            // other.
            (!integration.program.is_empty())
                .then(|| json_to_sql(INTEGRATIONS, "program", &integration.program))
                .transpose()?,
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("integration", id, e))
}

/// Record a remote agent: its configuration as read, and the card it was
/// last read with, if any. Commits with its extension's
/// `extension.installed`, or with `integration.card.recorded`.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for an unknown extension or
/// card artifact, and [`StoreError::Domain`] when the extension is not an
/// integration.
pub(crate) fn record_remote_agent(tx: &Transaction<'_>, agent: &RemoteAgent) -> StoreResult<()> {
    let id = agent.extension_id.to_string();
    an_integration(tx, &id)?;
    // An MCP server's tools are its own: one whose configuration now names
    // a remote agent offers none of them.
    tx.execute(
        "UPDATE integration_tools SET available = 0 WHERE extension_id = ?1",
        [&id],
    )?;
    let card = agent.card.as_ref();
    tx.execute(
        &format!(
            "INSERT INTO integrations ({REMOTE_AGENT_COLUMNS}, protocol, server_description)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'A2A', NULL)
             ON CONFLICT(extension_id) DO UPDATE SET
                name = excluded.name, protocol = 'A2A', config = excluded.config,
                catalog_version = excluded.catalog_version,
                protocol_version = excluded.protocol_version, server_description = NULL,
                program = NULL,
                card_artifact_id = excluded.card_artifact_id,
                card_digest = excluded.card_digest, card_name = excluded.card_name,
                card_agent_version = excluded.card_agent_version,
                card_description = excluded.card_description,
                card_endpoint = excluded.card_endpoint, card_tenant = excluded.card_tenant,
                card_streaming = excluded.card_streaming,
                card_fetched_at = excluded.card_fetched_at"
        ),
        params![
            &id,
            agent.name,
            json_to_sql(INTEGRATIONS, "config", &agent.config)?,
            u64_to_sql(INTEGRATIONS, "catalog_version", agent.card_version)?,
            card.map(|c| c.protocol_version.clone()),
            card.map(|c| c.artifact_id.to_string()),
            card.map(|c| c.digest.to_string()),
            card.map(|c| c.name.clone()),
            card.map(|c| c.version.clone()),
            card.map(|c| c.description.clone()),
            card.map(|c| c.endpoint.clone()),
            card.and_then(|c| c.tenant.clone()),
            card.map(|c| c.streaming),
            card.map(|c| c.fetched_at.to_rfc3339()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("remote agent", id, e))
}

/// Record a program agent: its configuration as read. Commits with its
/// extension's `extension.installed`.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for an unknown extension, and
/// [`StoreError::Domain`] when the extension is not an integration or the
/// configuration is one no program agent may have.
pub(crate) fn record_program_agent(tx: &Transaction<'_>, agent: &ProgramAgent) -> StoreResult<()> {
    agent.config.validate()?;
    let id = agent.extension_id.to_string();
    an_integration(tx, &id)?;
    // A configuration that changed protocol leaves nothing of the other
    // behind: an MCP server's tools, or a remote agent's card.
    tx.execute(
        "UPDATE integration_tools SET available = 0 WHERE extension_id = ?1",
        [&id],
    )?;
    tx.execute(
        "INSERT INTO integrations (extension_id, name, protocol, config)
         VALUES (?1, ?2, 'PROGRAM', ?3)
         ON CONFLICT(extension_id) DO UPDATE SET
            name = excluded.name, protocol = 'PROGRAM', config = excluded.config,
            catalog_version = 0, protocol_version = NULL, server_description = NULL,
            program = NULL, card_artifact_id = NULL, card_digest = NULL, card_name = NULL,
            card_agent_version = NULL, card_description = NULL, card_endpoint = NULL,
            card_tenant = NULL, card_streaming = NULL, card_fetched_at = NULL",
        params![
            &id,
            agent.name,
            json_to_sql(INTEGRATIONS, "config", &agent.config)?
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("program agent", id, e))
}

/// Refuse an integration row for anything but an integration's extension.
fn an_integration(tx: &Transaction<'_>, id: &str) -> StoreResult<()> {
    let class: Option<String> = tx
        .query_row("SELECT class FROM extensions WHERE id = ?1", [&id], |row| {
            row.get(0)
        })
        .optional()?;
    match class {
        None => Err(StoreError::MissingReference {
            entity: "integration",
            id: id.to_owned(),
        }),
        Some(class) if class != enum_to_sql(&ExtensionClass::ExternalIntegration)? => {
            Err(oath_core::error::DomainError::Malformed {
                field: "integration.extension_id",
                reason: "names an extension that is not an integration",
            }
            .into())
        }
        Some(_) => Ok(()),
    }
}

/// Replace an integration's catalog with what its server listed. Commits
/// with `integration.catalog.updated`.
///
/// Every tool not in `tools` is kept, unavailable, so a selection of it is
/// refused saying why rather than as unknown. Resources and prompts are
/// replaced whole: one no longer listed is not kept, since a URI is read
/// only when its server listed it. `catalog_version` must exceed the stored
/// one: a catalog is never replaced by an older listing.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown integration,
/// [`StoreError::InvalidTransition`] for a version not above the stored
/// one, [`StoreError::AlreadyExists`] for a local name another available
/// tool has, or a resource or prompt listed twice, and
/// [`StoreError::Domain`] for an item of another integration's or one the
/// domain refuses.
// One argument for each of `StateMutation::ReplaceIntegrationCatalog`'s
// fields, the listing being one record of the server's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn replace_catalog(
    tx: &Transaction<'_>,
    extension_id: ExtensionId,
    catalog_version: u64,
    protocol_version: Option<&str>,
    server_description: Option<&str>,
    tools: &[IntegrationTool],
    resources: &[IntegrationResource],
    prompts: &[IntegrationPrompt],
) -> StoreResult<()> {
    let id = extension_id.to_string();
    let stored: Option<i64> = tx
        .query_row(
            "SELECT catalog_version FROM integrations WHERE extension_id = ?1",
            [&id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(stored) = stored else {
        return Err(StoreError::NotFound {
            entity: "integration",
            id,
        });
    };
    let stored = u64_from_sql(INTEGRATIONS, "catalog_version", stored)?;
    if catalog_version <= stored {
        return Err(StoreError::InvalidTransition {
            entity: "integration",
            id,
            actual: format!("catalog version {stored}"),
            target: "a later catalog version",
        });
    }
    let version = u64_to_sql(INTEGRATIONS, "catalog_version", catalog_version)?;
    tx.execute(
        "UPDATE integrations SET catalog_version = ?1, protocol_version = ?2,
                server_description = ?3
         WHERE extension_id = ?4",
        params![version, protocol_version, server_description, &id],
    )?;
    // The integration listed now holds its name's local tool names: another
    // record of the same name, one no longer found where it was, gives its
    // tools up to it.
    tx.execute(
        "UPDATE integration_tools SET available = 0
         WHERE available = 1 AND extension_id IN (
             SELECT other.extension_id FROM integrations other, integrations this
             WHERE this.extension_id = ?1 AND other.name = this.name
               AND other.extension_id != ?1)",
        [&id],
    )?;
    tx.execute(
        "UPDATE integration_tools SET available = 0 WHERE extension_id = ?1",
        [&id],
    )?;
    for tool in tools {
        if tool.extension_id != extension_id {
            return Err(oath_core::error::DomainError::Malformed {
                field: "integration_tool.extension_id",
                reason: "a catalog lists only its own integration's tools",
            }
            .into());
        }
        // What was accepted is kept unless the listing accepts it: only a
        // first listing does, and a person's acceptance is its own
        // mutation, so a listing never undoes one that committed while it
        // was read. The three are written together.
        let accepted = match (&tool.accepted_digest, &tool.accepted) {
            (Some(digest), Some(definition)) => Some((
                digest.to_string(),
                definition.description.clone(),
                json_to_sql(TOOLS, "accepted_input_schema", &definition.input_schema)?,
            )),
            (None, None) => None,
            _ => {
                return Err(oath_core::error::DomainError::Malformed {
                    field: "integration_tool.accepted",
                    reason: "a tool's accepted digest and definition are written together",
                }
                .into());
            }
        };
        let (accepted_digest, accepted_description, accepted_schema) = match accepted {
            Some((digest, description, schema)) => (Some(digest), Some(description), Some(schema)),
            None => (None, None, None),
        };
        tx.execute(
            &format!(
                "INSERT INTO integration_tools ({TOOL_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12)
                 ON CONFLICT(extension_id, remote_name) DO UPDATE SET
                    local_name = excluded.local_name, description = excluded.description,
                    input_schema = excluded.input_schema, annotations = excluded.annotations,
                    classification = excluded.classification,
                    catalog_version = excluded.catalog_version, available = 1,
                    definition_digest = excluded.definition_digest,
                    accepted_digest = CASE WHEN excluded.accepted_digest IS NULL
                        THEN accepted_digest ELSE excluded.accepted_digest END,
                    accepted_description = CASE WHEN excluded.accepted_digest IS NULL
                        THEN accepted_description ELSE excluded.accepted_description END,
                    accepted_input_schema = CASE WHEN excluded.accepted_digest IS NULL
                        THEN accepted_input_schema ELSE excluded.accepted_input_schema END"
            ),
            params![
                &id,
                tool.remote_name,
                tool.local_name,
                tool.description,
                json_to_sql(TOOLS, "input_schema", &tool.input_schema)?,
                json_to_sql(TOOLS, "annotations", &tool.annotations)?,
                enum_to_sql(&tool.classification)?,
                version,
                tool.definition_digest.as_ref().map(ToString::to_string),
                accepted_digest,
                accepted_description,
                accepted_schema,
            ],
        )
        .map_err(|e| classify_insert_error("integration tool", tool.local_name.clone(), e))?;
    }
    replace_resources(tx, extension_id, version, resources)?;
    replace_prompts(tx, extension_id, version, prompts)?;
    Ok(())
}

/// Replace an integration's resources with `resources`, each at `version`.
fn replace_resources(
    tx: &Transaction<'_>,
    extension_id: ExtensionId,
    version: i64,
    resources: &[IntegrationResource],
) -> StoreResult<()> {
    let id = extension_id.to_string();
    tx.execute(
        "DELETE FROM integration_resources WHERE extension_id = ?1",
        [&id],
    )?;
    for resource in resources {
        if resource.extension_id != extension_id {
            return Err(oath_core::error::DomainError::Malformed {
                field: "integration_resource.extension_id",
                reason: "a catalog lists only its own integration's resources",
            }
            .into());
        }
        resource.validate()?;
        tx.execute(
            &format!(
                "INSERT INTO integration_resources ({RESOURCE_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
            ),
            params![
                &id,
                resource.uri,
                resource.template,
                resource.name,
                resource.title,
                resource.description,
                resource.media_type,
                version,
            ],
        )
        .map_err(|e| classify_insert_error("integration resource", resource.uri.clone(), e))?;
    }
    Ok(())
}

/// Replace an integration's prompts with `prompts`, each at `version`.
fn replace_prompts(
    tx: &Transaction<'_>,
    extension_id: ExtensionId,
    version: i64,
    prompts: &[IntegrationPrompt],
) -> StoreResult<()> {
    let id = extension_id.to_string();
    tx.execute(
        "DELETE FROM integration_prompts WHERE extension_id = ?1",
        [&id],
    )?;
    for prompt in prompts {
        if prompt.extension_id != extension_id {
            return Err(oath_core::error::DomainError::Malformed {
                field: "integration_prompt.extension_id",
                reason: "a catalog lists only its own integration's prompts",
            }
            .into());
        }
        prompt.validate()?;
        tx.execute(
            &format!(
                "INSERT INTO integration_prompts ({PROMPT_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
            ),
            params![
                &id,
                prompt.name,
                prompt.title,
                prompt.description,
                json_to_sql(PROMPTS, "arguments", &prompt.arguments)?,
                version,
            ],
        )
        .map_err(|e| classify_insert_error("integration prompt", prompt.name.clone(), e))?;
    }
    Ok(())
}

/// Record a selection, or mark one used again: `last_used_at` moves, and
/// `selected_at` keeps its first value. Commits with the operation that
/// selected or called the tool.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for an unknown agent, task or
/// extension.
pub(crate) fn record_selection(
    tx: &Transaction<'_>,
    selection: &IntegrationSelection,
) -> StoreResult<()> {
    tx.execute(
        &format!(
            "INSERT INTO integration_selections ({SELECTION_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(agent_id, task_id, local_name) DO UPDATE SET
                extension_id = excluded.extension_id, last_used_at = excluded.last_used_at"
        ),
        params![
            selection.agent_id.to_string(),
            selection.task_id.to_string(),
            selection.extension_id.to_string(),
            selection.local_name,
            selection.selected_at.to_rfc3339(),
            selection.last_used_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("integration selection", selection.local_name.clone(), e))
}

/// Drop a selection, the least recently used when a seventeenth is selected.
/// Dropping one that is not there changes nothing.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] for a failure of the store.
pub(crate) fn drop_selection(
    tx: &Transaction<'_>,
    agent_id: AgentId,
    task_id: TaskId,
    local_name: &str,
) -> StoreResult<()> {
    tx.execute(
        "DELETE FROM integration_selections
         WHERE agent_id = ?1 AND task_id = ?2 AND local_name = ?3",
        params![agent_id.to_string(), task_id.to_string(), local_name],
    )?;
    Ok(())
}

/// Accept `tools` of `extension_id`'s integration, each at its digest, which
/// must be the digest of the definition its server last listed: the
/// definition is kept as the one accepted. Commits with
/// `integration.tools.accepted`.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] for a tool whose definition is
/// no longer the one accepted, a listing having changed it since it was
/// shown, so no acceptance commits for a definition a person never saw, and
/// [`StoreError::NotFound`] for a tool the integration never listed.
pub(crate) fn accept_tools(
    tx: &Transaction<'_>,
    extension_id: ExtensionId,
    tools: &[oath_core::event::AcceptedTool],
) -> StoreResult<()> {
    let id = extension_id.to_string();
    for tool in tools {
        let changed = tx.execute(
            "UPDATE integration_tools SET accepted_digest = definition_digest,
                    accepted_description = description, accepted_input_schema = input_schema
             WHERE extension_id = ?1 AND remote_name = ?2 AND definition_digest = ?3",
            params![&id, tool.tool, tool.digest.to_string()],
        )?;
        if changed == 1 {
            continue;
        }
        let listed: Option<Option<String>> = tx
            .query_row(
                "SELECT definition_digest FROM integration_tools
                 WHERE extension_id = ?1 AND remote_name = ?2",
                params![&id, tool.tool],
                |row| row.get(0),
            )
            .optional()?;
        return Err(match listed {
            None => StoreError::NotFound {
                entity: "integration tool",
                id: format!("{id}/{}", tool.tool),
            },
            Some(listed) => StoreError::InvalidTransition {
                entity: "integration tool",
                id: format!("{id}/{}", tool.tool),
                actual: format!("listed at {}", listed.as_deref().unwrap_or("no digest")),
                target: "accepted at the digest listed",
            },
        });
    }
    Ok(())
}

/// Record a skill's activation, or one of its files loaded. Commits with
/// `skill.activated` or `skill.reference.loaded`.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] for a skill already active for the
/// task, or a file already loaded, and [`StoreError::MissingReference`] for
/// an unknown agent, task or extension.
pub(crate) fn insert_activation(
    tx: &Transaction<'_>,
    activation: &SkillActivation,
) -> StoreResult<()> {
    tx.execute(
        &format!(
            "INSERT INTO skill_activations ({ACTIVATION_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
        ),
        params![
            activation.agent_id.to_string(),
            activation.task_id.to_string(),
            activation.extension_id.to_string(),
            activation.digest.to_string(),
            activation.reference,
            activation.activated_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| {
        classify_insert_error(
            "skill activation",
            activation
                .reference
                .clone()
                .unwrap_or_else(|| activation.extension_id.to_string()),
            e,
        )
    })
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/// One extension.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, extension_id: ExtensionId) -> StoreResult<Option<Extension>> {
    connection
        .query_row(
            &format!("SELECT {EXTENSION_COLUMNS} FROM extensions WHERE id = ?1"),
            [extension_id.to_string()],
            |row| Ok(extension_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The extension recorded at a source and location.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find(
    connection: &Connection,
    source: ExtensionSource,
    location: &str,
) -> StoreResult<Option<Extension>> {
    connection
        .query_row(
            &format!(
                "SELECT {EXTENSION_COLUMNS} FROM extensions WHERE source = ?1 AND location = ?2"
            ),
            params![enum_to_sql(&source)?, location],
            |row| Ok(extension_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every extension, by class, name and source.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list(connection: &Connection) -> StoreResult<Vec<Extension>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {EXTENSION_COLUMNS} FROM extensions ORDER BY class, name, source, location"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(extension_from_row(row)?);
    }
    Ok(out)
}

/// One MCP integration; `None` for a remote agent, as for no integration.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_integration(
    connection: &Connection,
    extension_id: ExtensionId,
) -> StoreResult<Option<Integration>> {
    connection
        .query_row(
            &format!(
                "SELECT {INTEGRATION_COLUMNS} FROM integrations
                 WHERE extension_id = ?1 AND protocol = 'MCP'"
            ),
            [extension_id.to_string()],
            |row| Ok(integration_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The integration with a configured name, the most recently recorded of
/// them when more than one record holds it: a name is unique among the
/// integrations found, not among every one recorded. A caller that knows which
/// was found asks by that instead. Never an editor's server: its name is its
/// session's alone, and a rule or a person naming an integration means one the
/// host was configured.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_integration(connection: &Connection, name: &str) -> StoreResult<Option<Integration>> {
    connection
        .query_row(
            &format!(
                "SELECT {INTEGRATION_COLUMNS} FROM integrations
                 WHERE name = ?1 AND protocol = 'MCP'
                   AND (SELECT source FROM extensions WHERE id = extension_id) <> 'EDITOR'
                 ORDER BY (SELECT updated_at FROM extensions WHERE id = extension_id) DESC,
                          extension_id DESC
                 LIMIT 1"
            ),
            [name],
            |row| Ok(integration_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The remote agent configured under `name`, the most recently recorded
/// where more than one record has it: what a policy rule naming one resolves to.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_remote_agent(connection: &Connection, name: &str) -> StoreResult<Option<RemoteAgent>> {
    let id: Option<String> = connection
        .query_row(
            "SELECT extension_id FROM integrations
             WHERE name = ?1 AND protocol = 'A2A'
             ORDER BY (SELECT updated_at FROM extensions WHERE id = extension_id) DESC,
                      extension_id DESC
             LIMIT 1",
            [name],
            |row| row.get(0),
        )
        .optional()?;
    match id {
        Some(id) => get_remote_agent(
            connection,
            id_from_sql("integrations", "extension_id", &id)?,
        ),
        None => Ok(None),
    }
}

/// One remote agent; `None` for an MCP integration, as for no integration.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_remote_agent(
    connection: &Connection,
    extension_id: ExtensionId,
) -> StoreResult<Option<RemoteAgent>> {
    connection
        .query_row(
            &format!(
                "SELECT {REMOTE_AGENT_COLUMNS} FROM integrations
                 WHERE extension_id = ?1 AND protocol = 'A2A'"
            ),
            [extension_id.to_string()],
            |row| Ok(remote_agent_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every remote agent recorded, by name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn remote_agents(connection: &Connection) -> StoreResult<Vec<RemoteAgent>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {REMOTE_AGENT_COLUMNS} FROM integrations WHERE protocol = 'A2A'
         ORDER BY name, extension_id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(remote_agent_from_row(row)?);
    }
    Ok(out)
}

/// The program agent configured under `name`, the most recently recorded
/// where more than one record has it: what a policy rule naming one resolves to.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_program_agent(
    connection: &Connection,
    name: &str,
) -> StoreResult<Option<ProgramAgent>> {
    connection
        .query_row(
            "SELECT extension_id, name, config FROM integrations
             WHERE name = ?1 AND protocol = 'PROGRAM'
             ORDER BY (SELECT updated_at FROM extensions WHERE id = extension_id) DESC,
                      extension_id DESC
             LIMIT 1",
            [name],
            |row| Ok(program_agent_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// One program agent; `None` for any other integration, as for none.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_program_agent(
    connection: &Connection,
    extension_id: ExtensionId,
) -> StoreResult<Option<ProgramAgent>> {
    connection
        .query_row(
            "SELECT extension_id, name, config FROM integrations
             WHERE extension_id = ?1 AND protocol = 'PROGRAM'",
            [extension_id.to_string()],
            |row| Ok(program_agent_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every program agent recorded, by name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn program_agents(connection: &Connection) -> StoreResult<Vec<ProgramAgent>> {
    let mut statement = connection.prepare(
        "SELECT extension_id, name, config FROM integrations WHERE protocol = 'PROGRAM'
         ORDER BY name, extension_id",
    )?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(program_agent_from_row(row)?);
    }
    Ok(out)
}

/// An integration's tools, by remote name; with `available_only`, only those
/// its server still lists.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn tools(
    connection: &Connection,
    extension_id: ExtensionId,
    available_only: bool,
) -> StoreResult<Vec<IntegrationTool>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {TOOL_COLUMNS} FROM integration_tools
         WHERE extension_id = ?1 AND (available = 1 OR ?2 = 0)
         ORDER BY remote_name"
    ))?;
    let mut rows = statement.query(params![extension_id.to_string(), available_only])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(tool_from_row(row)?);
    }
    Ok(out)
}

/// The tool a local name names, available first: a local name is unique
/// among available tools, and an unavailable one is returned only when no
/// available tool has the name, so a caller can say it disappeared.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_tool(
    connection: &Connection,
    local_name: &str,
) -> StoreResult<Option<IntegrationTool>> {
    connection
        .query_row(
            &format!(
                "SELECT {TOOL_COLUMNS} FROM integration_tools WHERE local_name = ?1
                 ORDER BY available DESC, catalog_version DESC LIMIT 1"
            ),
            [local_name],
            |row| Ok(tool_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// An integration's resources and templates as its server last listed them,
/// templates after resources, each by URI.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn resources(
    connection: &Connection,
    extension_id: ExtensionId,
) -> StoreResult<Vec<IntegrationResource>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {RESOURCE_COLUMNS} FROM integration_resources
         WHERE extension_id = ?1 ORDER BY template, uri"
    ))?;
    let mut rows = statement.query([extension_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let resource = IntegrationResource {
            extension_id: id_from_sql(RESOURCES, "extension_id", &column::<String>(row, 0)?)?,
            uri: column(row, 1)?,
            template: column(row, 2)?,
            name: column(row, 3)?,
            title: opt_text(row, 4)?,
            description: opt_text(row, 5)?,
            media_type: opt_text(row, 6)?,
            catalog_version: u64_from_sql(RESOURCES, "catalog_version", column(row, 7)?)?,
        };
        resource
            .validate()
            .map_err(|e| StoreError::corrupt(RESOURCES, "row", e))?;
        out.push(resource);
    }
    Ok(out)
}

/// An integration's prompts as its server last listed them, by name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn prompts(
    connection: &Connection,
    extension_id: ExtensionId,
) -> StoreResult<Vec<IntegrationPrompt>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {PROMPT_COLUMNS} FROM integration_prompts WHERE extension_id = ?1 ORDER BY name"
    ))?;
    let mut rows = statement.query([extension_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let prompt = IntegrationPrompt {
            extension_id: id_from_sql(PROMPTS, "extension_id", &column::<String>(row, 0)?)?,
            name: column(row, 1)?,
            title: opt_text(row, 2)?,
            description: opt_text(row, 3)?,
            arguments: json_from_sql(PROMPTS, "arguments", &column::<String>(row, 4)?)?,
            catalog_version: u64_from_sql(PROMPTS, "catalog_version", column(row, 5)?)?,
        };
        prompt
            .validate()
            .map_err(|e| StoreError::corrupt(PROMPTS, "row", e))?;
        out.push(prompt);
    }
    Ok(out)
}

/// An agent's selections for its task, least recently used first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn selections(
    connection: &Connection,
    agent_id: AgentId,
    task_id: TaskId,
) -> StoreResult<Vec<IntegrationSelection>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {SELECTION_COLUMNS} FROM integration_selections
         WHERE agent_id = ?1 AND task_id = ?2
         ORDER BY last_used_at, selected_at, local_name"
    ))?;
    let mut rows = statement.query(params![agent_id.to_string(), task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(selection_from_row(row)?);
    }
    Ok(out)
}

/// Every selection of every task of `session_id`, by local name, the
/// distinct tools the session's agents selected: what a client is told is held
/// back.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn session_selections(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<IntegrationSelection>> {
    let mut statement = connection.prepare(
        "SELECT s.agent_id, s.task_id, s.extension_id, s.local_name, s.selected_at,
                s.last_used_at
         FROM integration_selections s JOIN tasks t ON t.id = s.task_id
         WHERE t.session_id = ?1
         ORDER BY s.local_name, s.selected_at",
    )?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(selection_from_row(row)?);
    }
    Ok(out)
}

/// An agent's activations for its task, oldest first: each skill, then the
/// files of it loaded.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn activations(
    connection: &Connection,
    agent_id: AgentId,
    task_id: TaskId,
) -> StoreResult<Vec<SkillActivation>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {ACTIVATION_COLUMNS} FROM skill_activations
         WHERE agent_id = ?1 AND task_id = ?2
         ORDER BY activated_at, rowid"
    ))?;
    let mut rows = statement.query(params![agent_id.to_string(), task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(activation_from_row(row)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

fn digest_from_sql(
    table: &'static str,
    name: &'static str,
    raw: &str,
) -> StoreResult<ContentDigest> {
    raw.parse::<ContentDigest>()
        .map_err(|e| StoreError::corrupt(table, name, e))
}

fn extension_from_row(row: &rusqlite::Row<'_>) -> StoreResult<Extension> {
    let extension = Extension {
        id: id_from_sql::<ExtensionId>(EXTENSIONS, "id", &column::<String>(row, 0)?)?,
        identity: ExtensionIdentity {
            class: enum_from_sql(EXTENSIONS, "class", &column::<String>(row, 1)?)?,
            publisher: column(row, 2)?,
            name: column(row, 3)?,
            version: column(row, 4)?,
            digest: digest_from_sql(EXTENSIONS, "digest", &column::<String>(row, 5)?)?,
        },
        source: enum_from_sql(EXTENSIONS, "source", &column::<String>(row, 6)?)?,
        location: column(row, 7)?,
        workspace_id: opt_id_from_sql::<WorkspaceId>(
            EXTENSIONS,
            "workspace_id",
            opt_text(row, 8)?,
        )?,
        status: enum_from_sql::<ExtensionStatus>(EXTENSIONS, "status", &column::<String>(row, 9)?)?,
        session_id: opt_id_from_sql::<SessionId>(EXTENSIONS, "session_id", opt_text(row, 14)?)?,
        enabled_digest: opt_text(row, 10)?
            .map(|raw| digest_from_sql(EXTENSIONS, "enabled_digest", &raw))
            .transpose()?,
        installed_identity: opt_text(row, 11)?
            .map(|raw| json_from_sql(EXTENSIONS, "installed_identity", &raw))
            .transpose()?,
        created_at: timestamp_from_sql(EXTENSIONS, "created_at", &column::<String>(row, 12)?)?,
        updated_at: timestamp_from_sql(EXTENSIONS, "updated_at", &column::<String>(row, 13)?)?,
    };
    extension
        .validate()
        .map_err(|e| StoreError::corrupt(EXTENSIONS, "row", e))?;
    Ok(extension)
}

fn integration_from_row(row: &rusqlite::Row<'_>) -> StoreResult<Integration> {
    Ok(Integration {
        extension_id: id_from_sql::<ExtensionId>(
            INTEGRATIONS,
            "extension_id",
            &column::<String>(row, 0)?,
        )?,
        name: column(row, 1)?,
        config: json_from_sql(INTEGRATIONS, "config", &column::<String>(row, 2)?)?,
        catalog_version: u64_from_sql(INTEGRATIONS, "catalog_version", column::<i64>(row, 3)?)?,
        protocol_version: opt_text(row, 4)?,
        server_description: opt_text(row, 5)?,
        program: opt_text(row, 6)?
            .map(|raw| json_from_sql(INTEGRATIONS, "program", &raw))
            .transpose()?
            .unwrap_or_default(),
    })
}

fn remote_agent_from_row(row: &rusqlite::Row<'_>) -> StoreResult<RemoteAgent> {
    let card = match opt_text(row, 6)? {
        None => None,
        Some(digest) => Some(RemoteAgentCard {
            artifact_id: id_from_sql::<ArtifactId>(
                INTEGRATIONS,
                "card_artifact_id",
                &column::<String>(row, 5)?,
            )?,
            digest: digest_from_sql(INTEGRATIONS, "card_digest", &digest)?,
            name: column(row, 7)?,
            version: column(row, 8)?,
            description: column(row, 9)?,
            endpoint: column(row, 10)?,
            tenant: opt_text(row, 11)?,
            protocol_version: column(row, 4)?,
            streaming: column::<bool>(row, 12)?,
            fetched_at: timestamp_from_sql(
                INTEGRATIONS,
                "card_fetched_at",
                &column::<String>(row, 13)?,
            )?,
        }),
    };
    Ok(RemoteAgent {
        extension_id: id_from_sql::<ExtensionId>(
            INTEGRATIONS,
            "extension_id",
            &column::<String>(row, 0)?,
        )?,
        name: column(row, 1)?,
        config: json_from_sql(INTEGRATIONS, "config", &column::<String>(row, 2)?)?,
        card_version: u64_from_sql(INTEGRATIONS, "catalog_version", column::<i64>(row, 3)?)?,
        card,
    })
}

fn program_agent_from_row(row: &rusqlite::Row<'_>) -> StoreResult<ProgramAgent> {
    let agent = ProgramAgent {
        extension_id: id_from_sql::<ExtensionId>(
            INTEGRATIONS,
            "extension_id",
            &column::<String>(row, 0)?,
        )?,
        name: column(row, 1)?,
        config: json_from_sql(INTEGRATIONS, "config", &column::<String>(row, 2)?)?,
    };
    agent
        .config
        .validate()
        .map_err(|e| StoreError::corrupt(INTEGRATIONS, "config", e))?;
    Ok(agent)
}

fn tool_from_row(row: &rusqlite::Row<'_>) -> StoreResult<IntegrationTool> {
    Ok(IntegrationTool {
        extension_id: id_from_sql::<ExtensionId>(
            TOOLS,
            "extension_id",
            &column::<String>(row, 0)?,
        )?,
        remote_name: column(row, 1)?,
        local_name: column(row, 2)?,
        description: column(row, 3)?,
        input_schema: json_from_sql(TOOLS, "input_schema", &column::<String>(row, 4)?)?,
        annotations: json_from_sql(TOOLS, "annotations", &column::<String>(row, 5)?)?,
        classification: enum_from_sql(TOOLS, "classification", &column::<String>(row, 6)?)?,
        catalog_version: u64_from_sql(TOOLS, "catalog_version", column::<i64>(row, 7)?)?,
        available: column::<i64>(row, 8)? == 1,
        definition_digest: opt_text(row, 9)?
            .map(|raw| digest_from_sql(TOOLS, "definition_digest", &raw))
            .transpose()?,
        accepted_digest: opt_text(row, 10)?
            .map(|raw| digest_from_sql(TOOLS, "accepted_digest", &raw))
            .transpose()?,
        accepted: match (opt_text(row, 11)?, opt_text(row, 12)?) {
            (Some(description), Some(schema)) => Some(oath_core::extension::ToolDefinition {
                description,
                input_schema: json_from_sql(TOOLS, "accepted_input_schema", &schema)?,
            }),
            _ => None,
        },
    })
}

fn selection_from_row(row: &rusqlite::Row<'_>) -> StoreResult<IntegrationSelection> {
    Ok(IntegrationSelection {
        agent_id: id_from_sql::<AgentId>(SELECTIONS, "agent_id", &column::<String>(row, 0)?)?,
        task_id: id_from_sql::<TaskId>(SELECTIONS, "task_id", &column::<String>(row, 1)?)?,
        extension_id: id_from_sql::<ExtensionId>(
            SELECTIONS,
            "extension_id",
            &column::<String>(row, 2)?,
        )?,
        local_name: column(row, 3)?,
        selected_at: timestamp_from_sql(SELECTIONS, "selected_at", &column::<String>(row, 4)?)?,
        last_used_at: timestamp_from_sql(SELECTIONS, "last_used_at", &column::<String>(row, 5)?)?,
    })
}

fn activation_from_row(row: &rusqlite::Row<'_>) -> StoreResult<SkillActivation> {
    Ok(SkillActivation {
        agent_id: id_from_sql::<AgentId>(ACTIVATIONS, "agent_id", &column::<String>(row, 0)?)?,
        task_id: id_from_sql::<TaskId>(ACTIVATIONS, "task_id", &column::<String>(row, 1)?)?,
        extension_id: id_from_sql::<ExtensionId>(
            ACTIVATIONS,
            "extension_id",
            &column::<String>(row, 2)?,
        )?,
        digest: digest_from_sql(ACTIVATIONS, "digest", &column::<String>(row, 3)?)?,
        reference: opt_text(row, 4)?,
        activated_at: timestamp_from_sql(ACTIVATIONS, "activated_at", &column::<String>(row, 5)?)?,
    })
}
