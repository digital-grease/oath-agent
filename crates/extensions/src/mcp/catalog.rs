//! An integration's catalog: what its server listed, made into tool records
//! and recorded.
//!
//! A tool is offered only when its configuration's filters pass it. Its
//! local name is `mcp.<integration>.<tool>`, sanitized and at most 64
//! characters; a tool whose name would be longer, two of one integration's
//! tools that would share a local name, and one whose local name another
//! integration's available tool has, are each refused and recorded so. A
//! schema larger than 16 KiB is refused. Its classification is the one a
//! person gave in the configuration: read only when named so, whatever the
//! server's annotations claim.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::event::{DomainEvent, IntegrationCatalogUpdated, NewEvent, StreamRef};
use oath_core::extension::{Extension, Integration, IntegrationTool, mcp_tool_name};
use oath_core::time::Clock;
use oath_store::repository::extension;
use oath_store::{Database, EventWriter, StateMutation, StoreResult};

use super::client::{ListedTool, ServerInfo};
use crate::integration::{MAX_DESCRIPTION_CHARS, cut};
use crate::skill::MAX_SCHEMA_BYTES;

/// Why a listed tool is not offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolRefusal {
    /// Its local name would be longer than 64 characters.
    NameTooLong,
    /// Another of the server's tools would share its local name.
    NameShared,
    /// Another integration's available tool has its local name.
    NameTaken,
    /// Its input schema is larger than 16 KiB.
    SchemaTooLarge,
}

/// A catalog built from a listing.
#[derive(Debug, Clone, PartialEq)]
pub struct Catalog {
    /// The tools offered.
    pub tools: Vec<IntegrationTool>,
    /// The tools the filters passed and that were refused, by remote name.
    pub refused: Vec<(String, ToolRefusal)>,
    /// How many the server listed.
    pub listed: usize,
}

/// Build the catalog `listed` makes for `integration` at `version`.
#[must_use]
pub fn build(integration: &Integration, listed: &[ListedTool], version: u64) -> Catalog {
    let config = &integration.config;
    let mut by_local: BTreeMap<String, Vec<&ListedTool>> = BTreeMap::new();
    let mut refused = Vec::new();
    for tool in listed.iter().filter(|t| config.offers(&t.name)) {
        match mcp_tool_name(&integration.name, &tool.name) {
            Some(local) => by_local.entry(local).or_default().push(tool),
            None => refused.push((tool.name.clone(), ToolRefusal::NameTooLong)),
        }
    }
    let mut tools = Vec::new();
    for (local, group) in by_local {
        if group.len() > 1 {
            refused.extend(
                group
                    .iter()
                    .map(|t| (t.name.clone(), ToolRefusal::NameShared)),
            );
            continue;
        }
        let tool = group[0];
        if serde_json::to_vec(&tool.input_schema).map_or(true, |b| b.len() > MAX_SCHEMA_BYTES) {
            refused.push((tool.name.clone(), ToolRefusal::SchemaTooLarge));
            continue;
        }
        tools.push(IntegrationTool {
            extension_id: integration.extension_id,
            remote_name: tool.name.clone(),
            local_name: local,
            description: cut(tool.description.trim(), MAX_DESCRIPTION_CHARS),
            input_schema: tool.input_schema.clone(),
            annotations: tool.annotations.clone(),
            classification: config.classify(&tool.name),
            catalog_version: version,
            available: true,
        });
    }
    refused.sort_by(|a, b| a.0.cmp(&b.0));
    Catalog {
        tools,
        refused,
        listed: listed.len(),
    }
}

/// What a recorded listing changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The catalog's new version.
    pub version: u64,
    /// Tools offered now that were not before.
    pub added: u32,
    /// Tools offered before that are not now.
    pub removed: u32,
    /// Tools refused, by remote name.
    pub refused: Vec<(String, ToolRefusal)>,
}

/// List `extension`'s integration's catalog from `listed`, as `server`
/// described itself, and record it with `integration.catalog.updated`.
///
/// # Errors
///
/// Returns the store's error if the catalog cannot be recorded; an
/// integration not stored is the store's `NotFound`.
pub fn record(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension: &Extension,
    server: &ServerInfo,
    listed: &[ListedTool],
) -> StoreResult<Recorded> {
    let reader = db.reader()?;
    let integration = extension::get_integration(&reader, extension.id)?.ok_or_else(|| {
        oath_store::StoreError::NotFound {
            entity: "integration",
            id: extension.id.to_string(),
        }
    })?;
    let version = integration.catalog_version + 1;
    let mut catalog = build(&integration, listed, version);

    // A local name another integration's available tool has is refused here,
    // not left to the table's index, so one tool cannot fail a whole listing.
    // Another record of this integration's own name is not another
    // integration: it is this one, found before at another place, and gives
    // its tools up as this listing is recorded.
    let mut offered = Vec::new();
    for tool in std::mem::take(&mut catalog.tools) {
        let taken = match extension::find_tool(&reader, &tool.local_name)? {
            Some(other) if other.available && other.extension_id != extension.id => {
                extension::get_integration(&reader, other.extension_id)?
                    .is_none_or(|o| o.name != integration.name)
            }
            _ => false,
        };
        if taken {
            catalog
                .refused
                .push((tool.remote_name.clone(), ToolRefusal::NameTaken));
        } else {
            offered.push(tool);
        }
    }
    let before: BTreeSet<String> = extension::tools(&reader, extension.id, true)?
        .into_iter()
        .map(|t| t.remote_name)
        .collect();
    let now: BTreeSet<String> = offered.iter().map(|t| t.remote_name.clone()).collect();
    let added = u32::try_from(now.difference(&before).count()).unwrap_or(u32::MAX);
    let removed = u32::try_from(before.difference(&now).count()).unwrap_or(u32::MAX);

    writer.commit(
        NewEvent::builder(
            StreamRef::extension(extension.id),
            clock.now(),
            DomainEvent::IntegrationCatalogUpdated(IntegrationCatalogUpdated {
                extension_id: extension.id,
                identity: extension.identity.clone(),
                catalog_version: version,
                listed: u32::try_from(catalog.listed).unwrap_or(u32::MAX),
                added,
                removed,
                // Resources and prompts are listed; until then the host asks
                // for none.
                resources: 0,
                prompts: 0,
            }),
        )
        .build(),
        vec![StateMutation::ReplaceIntegrationCatalog {
            extension_id: extension.id,
            catalog_version: version,
            protocol_version: Some(server.protocol_version.clone()),
            server_description: server
                .description
                .as_deref()
                .map(|d| cut(d.trim(), MAX_DESCRIPTION_CHARS)),
            tools: offered,
            resources: Vec::new(),
            prompts: Vec::new(),
        }],
    )?;
    catalog.refused.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Recorded {
        version,
        added,
        removed,
        refused: catalog.refused,
    })
}
