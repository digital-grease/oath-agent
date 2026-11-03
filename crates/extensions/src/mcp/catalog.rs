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
//!
//! Its resources, resource templates and prompts are listed with its tools
//! and replaced whole with each listing, unless its configuration hides them with
//! `resources = false` or `prompts = false`. One the catalog cannot hold, a URI
//! past 2 KiB or a name listed twice, is left out and counted as refused; each
//! description and title is cut as a tool's is. What a server says of them is its
//! words, never an instruction.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::event::{DomainEvent, IntegrationCatalogUpdated, NewEvent, StreamRef};
use oath_core::extension::{
    Extension, Integration, IntegrationPrompt, IntegrationResource, IntegrationTool,
    PromptArgument, mcp_tool_name,
};
use oath_core::time::Clock;
use oath_store::repository::extension;
use oath_store::{Database, EventWriter, StateMutation, StoreResult};

use super::client::{ListedPrompt, ListedResource, ListedTool, ServerInfo};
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
    /// Resources and templates recorded.
    pub resources: u32,
    /// Prompts recorded.
    pub prompts: u32,
    /// Resources, templates and prompts left out, each by its URI or name:
    /// one the catalog cannot hold, or one listed twice.
    pub left_out: Vec<String>,
}

/// What one listing of a server holds: its tools, its resources and
/// templates, and its prompts.
#[derive(Debug, Clone, Copy, Default)]
pub struct Listing<'l> {
    /// Its tools.
    pub tools: &'l [ListedTool],
    /// Its resources and templates.
    pub resources: &'l [ListedResource],
    /// Its prompts.
    pub prompts: &'l [ListedPrompt],
}

/// The resources `listed` makes for `integration` at `version`, none when
/// its configuration hides them, and what was left out.
#[must_use]
pub fn resources(
    integration: &Integration,
    listed: &[ListedResource],
    version: u64,
) -> (Vec<IntegrationResource>, Vec<String>) {
    if !integration.config.resources {
        return (Vec::new(), Vec::new());
    }
    let cut_text = |text: &Option<String>| {
        text.as_deref()
            .map(|t| cut(t.trim(), MAX_DESCRIPTION_CHARS))
            .filter(|t| !t.is_empty())
    };
    let mut seen = BTreeSet::new();
    let mut kept = Vec::new();
    let mut left_out = Vec::new();
    for resource in listed {
        let record = IntegrationResource {
            extension_id: integration.extension_id,
            uri: resource.uri.clone(),
            template: resource.template,
            name: cut(resource.name.trim(), MAX_DESCRIPTION_CHARS),
            title: cut_text(&resource.title),
            description: cut_text(&resource.description),
            media_type: resource.mime_type.clone().filter(|m| !m.is_empty()),
            catalog_version: version,
        };
        if record.validate().is_err() || !seen.insert((record.template, record.uri.clone())) {
            left_out.push(cut(&resource.uri, 120));
            continue;
        }
        kept.push(record);
    }
    (kept, left_out)
}

/// The prompts `listed` makes for `integration` at `version`, none when its
/// configuration hides them, and what was left out.
#[must_use]
pub fn prompts(
    integration: &Integration,
    listed: &[ListedPrompt],
    version: u64,
) -> (Vec<IntegrationPrompt>, Vec<String>) {
    if !integration.config.prompts {
        return (Vec::new(), Vec::new());
    }
    let cut_text = |text: &Option<String>| {
        text.as_deref()
            .map(|t| cut(t.trim(), MAX_DESCRIPTION_CHARS))
            .filter(|t| !t.is_empty())
    };
    let mut seen = BTreeSet::new();
    let mut kept = Vec::new();
    let mut left_out = Vec::new();
    for prompt in listed {
        let record = IntegrationPrompt {
            extension_id: integration.extension_id,
            name: prompt.name.clone(),
            title: cut_text(&prompt.title),
            description: cut_text(&prompt.description),
            arguments: prompt
                .arguments
                .iter()
                .map(|(name, description, required)| PromptArgument {
                    name: name.clone(),
                    description: cut_text(description),
                    required: *required,
                })
                .collect(),
            catalog_version: version,
        };
        let bounded = record.arguments.len() <= oath_core::extension::MAX_PROMPT_ARGUMENTS;
        if !bounded || record.validate().is_err() || !seen.insert(record.name.clone()) {
            left_out.push(cut(&prompt.name, 120));
            continue;
        }
        kept.push(record);
    }
    (kept, left_out)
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
    record_listing(
        db,
        writer,
        clock,
        extension,
        server,
        Listing {
            tools: listed,
            ..Listing::default()
        },
    )
}

/// As [`record`], for a listing of its tools, resources and prompts, each
/// replaced whole and counted in `integration.catalog.updated`.
///
/// # Errors
///
/// As [`record`].
pub fn record_listing(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension: &Extension,
    server: &ServerInfo,
    listing: Listing<'_>,
) -> StoreResult<Recorded> {
    let listed = listing.tools;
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
    let (resources, mut left_out) = resources(&integration, listing.resources, version);
    let (prompts, prompts_left_out) = prompts(&integration, listing.prompts, version);
    left_out.extend(prompts_left_out);
    let resource_count = u32::try_from(resources.len()).unwrap_or(u32::MAX);
    let prompt_count = u32::try_from(prompts.len()).unwrap_or(u32::MAX);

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
                resources: resource_count,
                prompts: prompt_count,
                // A definition changed is 's to find, by its digest.
                changed: Vec::new(),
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
            resources,
            prompts,
        }],
    )?;
    catalog.refused.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Recorded {
        version,
        added,
        removed,
        refused: catalog.refused,
        resources: resource_count,
        prompts: prompt_count,
        left_out,
    })
}
