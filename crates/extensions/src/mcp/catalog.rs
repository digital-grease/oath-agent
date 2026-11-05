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
//!
//! # A tool's definition, and the one a person accepted
//!
//! A tool's definition is its remote name, its description and its input schema as
//! the server sent them, and its digest ([`definition_digest`]) is BLAKE3 over
//! their canonical encoding, its annotations left out, since they are hints no
//! model is shown. Each schema is walked as it is recorded
//! ([`crate::schema::walk`]), and one breaking a rule that cutting cannot meet is
//! refused as an oversized one is. The first listing an integration ever records
//! is accepted as it stands: trust on first use, a person having configured or
//! enabled the server just before (a **judgment**). From then on a tool whose
//! definition is not the one accepted, changed or newly listed, is held back
//! ([`IntegrationTool::held_back`]): the runtime offers it to no model, unselects
//! it, and refuses its call before any rule or question is consulted, so no
//! standing answer covers a definition a person never accepted. A person accepts
//! it with [`accept`], at the digest they were shown, recorded by
//! `integration.tools.accepted`. A listing that reorders the tools, or a schema's
//! keys, or repeats what was accepted, changes no digest and holds nothing back.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::event::{
    AcceptedTool, DomainEvent, IntegrationCatalogUpdated, IntegrationToolsAccepted, NewEvent,
    StreamRef,
};
use oath_core::extension::{
    Extension, Integration, IntegrationPrompt, IntegrationResource, IntegrationTool,
    PromptArgument, ToolDefinition, mcp_tool_name,
};
use oath_core::ids::{ExtensionId, PrincipalId};
use oath_core::time::Clock;
use oath_store::repository::extension;
use oath_store::{Database, EventWriter, StateMutation, StoreError, StoreResult};

use super::client::{ListedPrompt, ListedResource, ListedTool, ServerInfo};
use crate::integration::{MAX_DESCRIPTION_CHARS, cut};
use crate::schema::SchemaRefusal;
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
    /// Its input schema breaks a rule of the walk that cutting or dropping
    /// cannot meet.
    Schema(SchemaRefusal),
}

impl std::fmt::Display for ToolRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NameTooLong => f.write_str("its local name would be longer than 64 characters"),
            Self::NameShared => {
                f.write_str("another of the server's tools would share its local name")
            }
            Self::NameTaken => f.write_str("another integration's tool has its local name"),
            Self::SchemaTooLarge => f.write_str("its input schema is larger than 16 KiB"),
            Self::Schema(refusal) => f.write_str(refusal.message()),
        }
    }
}

/// The digest of a tool's definition: BLAKE3 over its remote name, its
/// description and its input schema as the server sent them, the schema's
/// keys sorted at every level ([`crate::encoding::canonical`]), its
/// annotations left out. Taken before the description is cut and the schema
/// walked, so what is cut or dropped is covered too.
#[must_use]
pub fn definition_digest(
    remote_name: &str,
    description: &str,
    input_schema: &serde_json::Value,
) -> ContentDigest {
    let definition = crate::encoding::canonical(&serde_json::json!({
        "name": remote_name,
        "description": description,
        "input_schema": input_schema,
    }));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"oath.mcp.tool.definition.v1\0");
    hasher.update(&serde_json::to_vec(&definition).expect("a JSON value serializes"));
    ContentDigest::new(
        DigestAlgorithm::Blake3,
        hasher.finalize().as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
}

/// The digest of a set of held-back tools, by which a person accepts every
/// one they were shown at once: BLAKE3 over each tool's remote name and its
/// definition's digest, in name order, each length-prefixed, so a set that
/// gained, lost or changed a tool since it was shown has another.
#[must_use]
pub fn held_back_digest<'t>(tools: impl IntoIterator<Item = &'t IntegrationTool>) -> ContentDigest {
    let mut held: Vec<(&str, String)> = tools
        .into_iter()
        .map(|tool| {
            (
                tool.remote_name.as_str(),
                tool.definition_digest
                    .as_ref()
                    .map_or_else(String::new, ToString::to_string),
            )
        })
        .collect();
    held.sort();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"oath.mcp.tools.held_back.v1\0");
    for (name, digest) in held {
        for part in [name, digest.as_str()] {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
    }
    ContentDigest::new(
        DigestAlgorithm::Blake3,
        hasher.finalize().as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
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
        let input_schema = match crate::schema::walk(&tool.input_schema) {
            Ok(walked) => walked,
            Err(refusal) => {
                refused.push((tool.name.clone(), ToolRefusal::Schema(refusal)));
                continue;
            }
        };
        tools.push(IntegrationTool {
            extension_id: integration.extension_id,
            remote_name: tool.name.clone(),
            local_name: local,
            description: cut(tool.description.trim(), MAX_DESCRIPTION_CHARS),
            input_schema,
            annotations: tool.annotations.clone(),
            classification: config.classify(&tool.name),
            catalog_version: version,
            available: true,
            definition_digest: Some(definition_digest(
                &tool.name,
                &tool.description,
                &tool.input_schema,
            )),
            // Whether it is accepted is the record's to decide, from what
            // was accepted before (`record_listing`).
            accepted_digest: None,
            accepted: None,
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
    /// Tools offered before and now whose definition changed since the
    /// listing before, by remote name, every one; the event names at most
    /// [`IntegrationCatalogUpdated::MAX_CHANGED_NAMED`].
    pub changed: Vec<String>,
    /// Tools listed now that are held back, changed or newly listed since a
    /// person accepted the integration's tools, by remote name.
    pub held_back: Vec<String>,
    /// Whether this was the first listing its integration recorded, whose
    /// tools were accepted as they stood.
    pub first: bool,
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
    // Every tool the integration ever listed, offered now or not: an
    // accepted digest survives a listing that drops the tool and one that
    // lists it again ('s note).
    let stored: BTreeMap<String, IntegrationTool> = extension::tools(&reader, extension.id, false)?
        .into_iter()
        .map(|t| (t.remote_name.clone(), t))
        .collect();
    let before: BTreeSet<String> = stored
        .values()
        .filter(|t| t.available)
        .map(|t| t.remote_name.clone())
        .collect();
    let now: BTreeSet<String> = offered.iter().map(|t| t.remote_name.clone()).collect();
    let added = u32::try_from(now.difference(&before).count()).unwrap_or(u32::MAX);
    let removed = u32::try_from(before.difference(&now).count()).unwrap_or(u32::MAX);

    // Trust on first use: the first listing an integration ever records, or the
    // first after migration 0041 gave its tools digests, is accepted as it
    // stands. **Judgment**, stricter than "none of its tools has a digest": an
    // integration listed before with no tools has none either, and a tool it
    // lists later is held back, not taken on first use, since its first listing
    // was the one a person enabled it for.
    let first = integration.catalog_version == 0
        || (!stored.is_empty() && stored.values().all(|t| t.definition_digest.is_none()));
    let mut changed = Vec::new();
    let mut held_back = Vec::new();
    for tool in &mut offered {
        let prior = stored.get(&tool.remote_name);
        // Changed since the listing before: one offered then and now whose
        // recorded definition differs. One newly listed is `added`.
        if let Some(prior) = prior.filter(|p| p.available)
            && let Some(listed) = &prior.definition_digest
            && tool.definition_digest.as_ref() != Some(listed)
        {
            changed.push(tool.remote_name.clone());
        }
        let accepted = if first {
            tool.accepted_digest.clone_from(&tool.definition_digest);
            tool.accepted = Some(ToolDefinition {
                description: tool.description.clone(),
                input_schema: tool.input_schema.clone(),
            });
            tool.accepted_digest.clone()
        } else {
            // Kept as stored: a listing never accepts after the first.
            prior.and_then(|p| p.accepted_digest.clone())
        };
        if accepted != tool.definition_digest {
            held_back.push(tool.remote_name.clone());
        }
    }
    changed.sort();
    held_back.sort();
    let named: Vec<String> = changed
        .iter()
        .take(IntegrationCatalogUpdated::MAX_CHANGED_NAMED)
        .cloned()
        .collect();
    let changed_unnamed = u32::try_from(changed.len() - named.len()).unwrap_or(u32::MAX);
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
                changed: named,
                changed_unnamed,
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
        changed,
        held_back,
        first,
        refused: catalog.refused,
        resources: resource_count,
        prompts: prompt_count,
        left_out,
    })
}

/// Why an acceptance did not happen.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AcceptError {
    /// No MCP integration has that id.
    #[error("integration {0} is not known to this host")]
    NotFound(ExtensionId),
    /// The integration lists no tool of that name.
    #[error("integration {integration} lists no tool named {tool}")]
    NoTool {
        /// The integration, by its configured name.
        integration: String,
        /// The tool asked for.
        tool: String,
    },
    /// What the person was shown is not what is listed now: a definition, or
    /// the set of tools held back, changed since.
    #[error(
        "integration {integration}'s tools changed since they were shown (now {now}); look at \
         them again with `oath extension tools {integration}` before accepting"
    )]
    Changed {
        /// The integration, by its configured name.
        integration: String,
        /// The digest now: the tool's definition's, or the held-back set's.
        now: ContentDigest,
    },
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What an acceptance accepted: each tool at the digest accepted, and
/// whether this acceptance recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The integration, by its configured name.
    pub integration: String,
    /// Each tool accepted, by remote name, with its digest and whether this
    /// acceptance recorded it: false for one already accepted at it.
    pub tools: Vec<(AcceptedTool, bool)>,
}

/// Accept, as `by`, the held-back tool `tool` of the MCP integration
/// `extension_id` at `digest`, the digest of its definition the person was
/// shown; or, with no `tool`, every tool of it held back, at `digest`, the
/// digest of that set ([`held_back_digest`]) as shown. Recorded by
/// `integration.tools.accepted`, attributed to the person, with each tool's
/// definition kept as the one accepted: one event for each
/// [`IntegrationToolsAccepted::MAX_TOOLS_NAMED`] tools, in name order, all
/// committed together. A person's standing answers, scoped by the tool's name,
/// then cover it again: they have looked at it. Accepting a tool already
/// accepted at `digest` records nothing.
///
/// # Errors
///
/// Returns [`AcceptError::Changed`] when what was shown is not what is listed
/// now, so no definition a person never saw is accepted; and the others for
/// an integration or a tool not known.
pub fn accept(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    extension_id: ExtensionId,
    tool: Option<&str>,
    digest: &ContentDigest,
    by: PrincipalId,
) -> Result<Accepted, AcceptError> {
    let reader = db.reader()?;
    let integration = extension::get_integration(&reader, extension_id)?
        .ok_or(AcceptError::NotFound(extension_id))?;
    let listed = extension::tools(&reader, extension_id, true)?;
    let changed = |now: ContentDigest| AcceptError::Changed {
        integration: integration.name.clone(),
        now,
    };
    let chosen: Vec<&IntegrationTool> = match tool {
        Some(name) => {
            let found = listed
                .iter()
                .find(|t| t.remote_name == name)
                .ok_or_else(|| AcceptError::NoTool {
                    integration: integration.name.clone(),
                    tool: name.to_owned(),
                })?;
            let Some(now) = found.definition_digest.clone() else {
                // Last listed: there is no digest to have shown, and nothing
                // held back to accept.
                return Ok(Accepted {
                    integration: integration.name,
                    tools: Vec::new(),
                });
            };
            if now != *digest {
                return Err(changed(now));
            }
            if !found.held_back() {
                return Ok(Accepted {
                    integration: integration.name.clone(),
                    tools: vec![(
                        AcceptedTool {
                            tool: found.remote_name.clone(),
                            digest: now,
                        },
                        false,
                    )],
                });
            }
            vec![found]
        }
        None => {
            let held: Vec<&IntegrationTool> = listed.iter().filter(|t| t.held_back()).collect();
            let now = held_back_digest(held.iter().copied());
            if now != *digest {
                return Err(changed(now));
            }
            held
        }
    };
    let accepted: Vec<AcceptedTool> = chosen
        .iter()
        .filter_map(|t| {
            t.definition_digest.clone().map(|digest| AcceptedTool {
                tool: t.remote_name.clone(),
                digest,
            })
        })
        .collect();
    if accepted.is_empty() {
        return Ok(Accepted {
            integration: integration.name,
            tools: Vec::new(),
        });
    }
    // One event names at most `MAX_TOOLS_NAMED` tools, so accepting every
    // held-back tool of a large server stays within what the event writer
    // takes; every share commits with the mutation accepting it, in one
    // transaction, so the acceptance is whole or nothing.
    let at = clock.now();
    let batch = accepted
        .chunks(IntegrationToolsAccepted::MAX_TOOLS_NAMED)
        .map(|share| {
            (
                NewEvent::builder(
                    StreamRef::extension(extension_id),
                    at,
                    DomainEvent::IntegrationToolsAccepted(IntegrationToolsAccepted {
                        extension_id,
                        tools: share.to_vec(),
                        accepted_by: by,
                    }),
                )
                .principal(by)
                .build(),
                vec![StateMutation::AcceptIntegrationTools {
                    extension_id,
                    tools: share.to_vec(),
                }],
            )
        })
        .collect();
    let committed = writer.commit_all(batch);
    match committed {
        Ok(_) => Ok(Accepted {
            integration: integration.name,
            tools: accepted.into_iter().map(|t| (t, true)).collect(),
        }),
        // A listing changed a definition between the read and the commit:
        // the store refused it whole, and the person is told as if it had
        // changed before they asked.
        Err(StoreError::InvalidTransition { .. }) => {
            let reader = db.reader()?;
            let listed = extension::tools(&reader, extension_id, true)?;
            let now = match tool {
                Some(name) => listed
                    .iter()
                    .find(|t| t.remote_name == name)
                    .and_then(|t| t.definition_digest.clone())
                    .unwrap_or_else(|| held_back_digest(std::iter::empty())),
                None => held_back_digest(listed.iter().filter(|t| t.held_back())),
            };
            Err(changed(now))
        }
        Err(other) => Err(other.into()),
    }
}
