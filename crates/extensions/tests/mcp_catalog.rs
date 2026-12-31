//! An integration's catalog, built and recorded.

use std::sync::Arc;

use serde_json::{Value, json};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::event::{DomainEvent, ExtensionInstalled, InstallCause, NewEvent, StreamRef};
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus, Integration,
    IntegrationConfig, IntegrationTransport, ToolClassification, WorkspaceRequest,
};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_extensions::mcp::catalog::{self, ToolRefusal};
use oath_extensions::mcp::{ListedTool, ServerInfo};
use oath_store::repository::extension;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter, SqliteEventStore,
    StateMutation,
};

pub(crate) struct Lab {
    _dir: tempfile::TempDir,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: EventWriter,
    pub(crate) clock: Arc<FixedClock>,
}

pub(crate) fn lab() -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 16);
    Lab {
        _dir: dir,
        db,
        writer,
        clock,
    }
}

pub(crate) fn config(read: &[&str], exclude: &[&str]) -> IntegrationConfig {
    IntegrationConfig {
        transport: IntegrationTransport::Stdio,
        command: vec!["/usr/bin/true".into()],
        directory: None,
        url: None,
        credential: None,
        header: None,
        description: None,
        workspace: WorkspaceRequest::None,
        read: read.iter().map(|s| (*s).to_owned()).collect(),
        include: vec!["*".into()],
        exclude: exclude.iter().map(|s| (*s).to_owned()).collect(),
        resources: true,
        prompts: true,
        data: None,
        declared: oath_core::extension::LaunchDeclaration::default(),
        pin: Vec::new(),
    }
}

pub(crate) fn integration(lab: &Lab, name: &str, config: IntegrationConfig) -> Extension {
    integration_at(
        lab,
        name,
        config,
        ExtensionSource::User,
        &format!("/config/{name}.toml"),
    )
}

fn integration_at(
    lab: &Lab,
    name: &str,
    config: IntegrationConfig,
    source: ExtensionSource,
    location: &str,
) -> Extension {
    let extension = Extension {
        id: oath_core::ids::ExtensionId::generate(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "user".into(),
            name: name.into(),
            version: "0.0.0".into(),
            digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![1; 32]).unwrap(),
        },
        source,
        location: location.to_owned(),
        workspace_id: None,
        status: ExtensionStatus::Available,
        session_id: None,
        enabled_digest: None,
        installed_identity: None,
        created_at: lab.clock.now(),
        updated_at: lab.clock.now(),
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::extension(extension.id),
                lab.clock.now(),
                DomainEvent::ExtensionInstalled(ExtensionInstalled {
                    extension_id: extension.id,
                    identity: extension.identity.clone(),
                    source: extension.source,
                    cause: InstallCause::Discovered,
                }),
            )
            .build(),
            vec![
                StateMutation::RecordExtension(Box::new(extension.clone())),
                StateMutation::RecordIntegration(Box::new(Integration {
                    extension_id: extension.id,
                    name: name.into(),
                    config,
                    catalog_version: 0,
                    protocol_version: None,
                    server_description: None,
                    program: Vec::new(),
                })),
            ],
        )
        .unwrap();
    extension
}

pub(crate) fn listed(name: &str) -> ListedTool {
    ListedTool {
        name: name.into(),
        description: format!("{name} does a thing"),
        input_schema: json!({"type": "object"}),
        // A server's claim; never what classifies the tool.
        annotations: json!({"readOnlyHint": true}),
    }
}

pub(crate) fn server() -> ServerInfo {
    ServerInfo {
        protocol_version: "2025-06-18".into(),
        offered: oath_extensions::mcp::Offered {
            tools: true,
            resources: true,
            prompts: true,
        },
        name: "fake".into(),
        version: "1".into(),
        description: Some("d".repeat(300)),
    }
}

// The filters decide what is offered, a person's `read` list decides the
// classification whatever the annotations say, and local names are sanitized, one
// too long cut and still offered; two sharing a local name, and a schema too
// large, are each refused, the rest offered.
#[test]
fn a_catalog_offers_what_its_configuration_passes_and_refuses_the_rest() {
    let lab = lab();
    let extension = integration(&lab, "git-hub", config(&["get_issue"], &["delete_repo"]));
    let integration = extension::get_integration(&lab.db.reader().unwrap(), extension.id)
        .unwrap()
        .unwrap();
    let mut huge = listed("huge");
    huge.input_schema = json!({"type": "object", "description": "x".repeat(17 * 1024)});
    let long = "t".repeat(80);
    let tools = [
        listed("get_issue"),
        listed("create-issue"),
        listed("create_issue"),
        listed("delete_repo"),
        listed(&long),
        huge,
    ];
    let built = catalog::build(&integration, &tools, 1);
    let offered: Vec<(&str, &str, ToolClassification)> = built
        .tools
        .iter()
        .map(|t| {
            (
                t.remote_name.as_str(),
                t.local_name.as_str(),
                t.classification,
            )
        })
        .collect();
    assert_eq!(
        offered,
        [
            (
                "get_issue",
                "mcp.git_hub.get_issue",
                ToolClassification::Read
            ),
            (
                long.as_str(),
                oath_core::extension::mcp_tool_name("git-hub", &long).as_str(),
                ToolClassification::Write
            )
        ]
    );
    assert!(built.tools[1].local_name.starts_with("mcp.git_hub.tttt"));
    let refused: Vec<(&str, &ToolRefusal)> =
        built.refused.iter().map(|(n, r)| (n.as_str(), r)).collect();
    assert_eq!(refused.len(), 3, "{refused:?}");
    assert!(refused.contains(&("create-issue", &ToolRefusal::NameShared)));
    assert!(refused.contains(&("create_issue", &ToolRefusal::NameShared)));
    assert!(refused.contains(&("huge", &ToolRefusal::SchemaTooLarge)));
    assert_eq!(built.listed, 6);
}

pub(crate) fn catalog_events(lab: &Lab, extension: &Extension) -> Vec<Value> {
    SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::for_stream(StreamRef::extension(extension.id)))
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::IntegrationCatalogUpdated(u) => Some(json!({
                "version": u.catalog_version, "listed": u.listed,
                "added": u.added, "removed": u.removed,
            })),
            _ => None,
        })
        .collect()
}

// Each listing is a new catalog version, recorded with how many tools were
// listed, added and removed; a tool the server stops listing is kept,
// unavailable; the server's revision and its description, cut to 200
// characters, are recorded.
#[test]
fn each_listing_is_a_new_version_and_keeps_what_disappeared() {
    let lab = lab();
    let github = integration(&lab, "github", config(&["a"], &[]));
    let first = catalog::record(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &github,
        &server(),
        &[listed("a"), listed("b")],
    )
    .unwrap();
    assert_eq!((first.version, first.added, first.removed), (1, 2, 0));
    let second = catalog::record(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &github,
        &server(),
        &[listed("a"), listed("c")],
    )
    .unwrap();
    assert_eq!((second.version, second.added, second.removed), (2, 1, 1));
    assert_eq!(
        catalog_events(&lab, &github),
        [
            json!({"version": 1, "listed": 2, "added": 2, "removed": 0}),
            json!({"version": 2, "listed": 2, "added": 1, "removed": 1}),
        ]
    );

    let reader = lab.db.reader().unwrap();
    let b = extension::find_tool(&reader, "mcp.github.b")
        .unwrap()
        .unwrap();
    assert!(!b.available, "kept, unavailable");
    let stored = extension::get_integration(&reader, github.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.catalog_version, 2);
    assert_eq!(stored.protocol_version.as_deref(), Some("2025-06-18"));
    assert_eq!(stored.server_description.unwrap().chars().count(), 200);
}

// A local name another integration's available tool already has refuses the
// newcomer's tool, not its whole listing.
#[test]
fn a_local_name_another_integration_has_is_refused_alone() {
    let lab = lab();
    let first = integration(&lab, "git-hub", config(&[], &[]));
    let second = integration(&lab, "git_hub", config(&[], &[]));
    catalog::record(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &first,
        &server(),
        &[listed("get")],
    )
    .unwrap();
    let recorded = catalog::record(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &second,
        &server(),
        &[listed("get"), listed("put")],
    )
    .unwrap();
    assert_eq!(
        recorded.refused,
        [("get".to_owned(), ToolRefusal::NameTaken)]
    );
    let reader = lab.db.reader().unwrap();
    assert_eq!(extension::tools(&reader, second.id, true).unwrap().len(), 1);
    assert_eq!(
        extension::find_tool(&reader, "mcp.git_hub.get")
            .unwrap()
            .unwrap()
            .extension_id,
        first.id
    );
}

// A name is unique among the integrations found, not among every one recorded.
// A configuration moved from the person's directory to the system's is a second
// record of the same name, which is stored, and whose listing takes the name's
// tools over from the first, which is no longer found.
#[test]
fn a_moved_integration_records_again_and_takes_its_tools_over() {
    let lab = lab();
    let before = integration_at(
        &lab,
        "github",
        config(&[], &[]),
        ExtensionSource::User,
        "/home/me/.config/oath/integrations/github.toml",
    );
    catalog::record(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &before,
        &server(),
        &[listed("get_issue")],
    )
    .unwrap();

    let after = integration_at(
        &lab,
        "github",
        config(&[], &[]),
        ExtensionSource::System,
        "/etc/oath/integrations/github.toml",
    );
    let recorded = catalog::record(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &after,
        &server(),
        &[listed("get_issue")],
    )
    .unwrap();
    assert!(recorded.refused.is_empty(), "{:?}", recorded.refused);

    let reader = lab.db.reader().unwrap();
    let held = extension::find_tool(&reader, "mcp.github.get_issue")
        .unwrap()
        .unwrap();
    assert_eq!(held.extension_id, after.id, "the newcomer holds the name");
    assert!(held.available);
    assert!(
        extension::tools(&reader, before.id, true)
            .unwrap()
            .is_empty(),
        "the old record gave its tools up"
    );
}

fn resource(uri: &str, template: bool) -> oath_extensions::mcp::ListedResource {
    oath_extensions::mcp::ListedResource {
        uri: uri.into(),
        template,
        name: uri.rsplit('/').next().unwrap_or("r").into(),
        title: Some("A title".into()),
        description: Some(format!("{}\nsecond line", "d".repeat(300))),
        mime_type: Some("text/plain".into()),
    }
}

fn prompt(name: &str, arguments: usize) -> oath_extensions::mcp::ListedPrompt {
    oath_extensions::mcp::ListedPrompt {
        name: name.into(),
        title: None,
        description: Some("Triage an issue.".into()),
        arguments: (0..arguments)
            .map(|i| (format!("a{i}"), None, i == 0))
            .collect(),
    }
}

// A listing's resources, templates and prompts are recorded with its tools,
// replaced whole with each listing and counted in
// `integration.catalog.updated`; one the catalog cannot hold, a URI past 2 KiB,
// a prompt with more than sixteen arguments, or one listed twice, is left out
// and said so; descriptions are cut as a tool's are.
#[test]
fn resources_and_prompts_are_recorded_whole_and_what_cannot_be_held_is_left_out() {
    let lab = lab();
    let github = integration(&lab, "github", config(&[], &[]));
    let long = format!(
        "file:///{}",
        "a".repeat(oath_core::extension::MAX_RESOURCE_URI_BYTES)
    );
    let resources = [
        resource("file:///notes/a", false),
        resource("file:///notes/a", false),
        resource("file:///notes/{name}", true),
        resource(&long, false),
    ];
    let prompts = [prompt("triage", 2), prompt("triage", 1), prompt("wide", 17)];
    let recorded = catalog::record_listing(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &github,
        &server(),
        catalog::Listing {
            tools: &[listed("a")],
            resources: &resources,
            prompts: &prompts,
        },
    )
    .unwrap();
    assert_eq!((recorded.resources, recorded.prompts), (2, 1));
    assert_eq!(recorded.left_out.len(), 4, "{:?}", recorded.left_out);
    let reader = lab.db.reader().unwrap();
    let kept = extension::resources(&reader, github.id).unwrap();
    assert_eq!(kept.len(), 2);
    assert!(
        kept.iter()
            .all(|r| r.description.as_ref().unwrap().chars().count() <= 200)
    );
    assert_eq!(
        extension::prompts(&reader, github.id).unwrap()[0]
            .arguments
            .len(),
        2
    );
    let updated = SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::for_stream(StreamRef::extension(github.id)))
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::IntegrationCatalogUpdated(u) => Some(u),
            _ => None,
        })
        .unwrap();
    assert_eq!((updated.resources, updated.prompts), (2, 1));

    // Replaced whole: the next listing's alone.
    catalog::record_listing(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &github,
        &server(),
        catalog::Listing {
            tools: &[listed("a")],
            resources: &[resource("file:///notes/b", false)],
            prompts: &[],
        },
    )
    .unwrap();
    let reader = lab.db.reader().unwrap();
    let kept = extension::resources(&reader, github.id).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].uri, "file:///notes/b");
    assert!(extension::prompts(&reader, github.id).unwrap().is_empty());
}

// `resources = false` and `prompts = false` record none of each, whatever the
// server lists.
#[test]
fn a_configuration_that_hides_resources_and_prompts_records_none() {
    let lab = lab();
    let mut hidden = config(&[], &[]);
    hidden.resources = false;
    hidden.prompts = false;
    let github = integration(&lab, "github", hidden);
    let recorded = catalog::record_listing(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &github,
        &server(),
        catalog::Listing {
            tools: &[listed("a")],
            resources: &[resource("file:///notes/a", false)],
            prompts: &[prompt("triage", 0)],
        },
    )
    .unwrap();
    assert_eq!((recorded.resources, recorded.prompts), (0, 0));
    let reader = lab.db.reader().unwrap();
    assert!(extension::resources(&reader, github.id).unwrap().is_empty());
    assert!(extension::prompts(&reader, github.id).unwrap().is_empty());
}
