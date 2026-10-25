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

struct Lab {
    _dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
}

fn lab() -> Lab {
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

fn config(read: &[&str], exclude: &[&str]) -> IntegrationConfig {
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
    }
}

fn integration(lab: &Lab, name: &str, config: IntegrationConfig) -> Extension {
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
                })),
            ],
        )
        .unwrap();
    extension
}

fn listed(name: &str) -> ListedTool {
    ListedTool {
        name: name.into(),
        description: format!("{name} does a thing"),
        input_schema: json!({"type": "object"}),
        // A server's claim; never what classifies the tool.
        annotations: json!({"readOnlyHint": true}),
    }
}

fn server() -> ServerInfo {
    ServerInfo {
        protocol_version: "2025-06-18".into(),
        name: "fake".into(),
        version: "1".into(),
        description: Some("d".repeat(300)),
    }
}

// The filters decide what is offered, a person's `read` list decides the
// classification whatever the annotations say, and local names are sanitized; a
// name too long, two sharing a local name, and a schema too large are each
// refused, the rest offered.
#[test]
fn a_catalog_offers_what_its_configuration_passes_and_refuses_the_rest() {
    let lab = lab();
    let extension = integration(&lab, "git-hub", config(&["get_issue"], &["delete_repo"]));
    let integration = extension::get_integration(&lab.db.reader().unwrap(), extension.id)
        .unwrap()
        .unwrap();
    let mut huge = listed("huge");
    huge.input_schema = json!({"type": "object", "description": "x".repeat(17 * 1024)});
    let tools = [
        listed("get_issue"),
        listed("create-issue"),
        listed("create_issue"),
        listed("delete_repo"),
        listed(&"t".repeat(80)),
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
        [(
            "get_issue",
            "mcp.git_hub.get_issue",
            ToolClassification::Read
        )]
    );
    let refused: Vec<(&str, &ToolRefusal)> =
        built.refused.iter().map(|(n, r)| (n.as_str(), r)).collect();
    assert_eq!(refused.len(), 4, "{refused:?}");
    assert!(refused.contains(&("create-issue", &ToolRefusal::NameShared)));
    assert!(refused.contains(&("create_issue", &ToolRefusal::NameShared)));
    assert!(refused.contains(&("huge", &ToolRefusal::SchemaTooLarge)));
    assert!(refused.iter().any(|(_, r)| **r == ToolRefusal::NameTooLong));
    assert_eq!(built.listed, 6);
}

fn catalog_events(lab: &Lab, extension: &Extension) -> Vec<Value> {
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
